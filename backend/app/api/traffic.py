"""
API REST - Analisis de Trafico con Machine Learning

Modelos: v4-c (corrida final_v4c_20261130, contrato cicflow_v4b de 76
características; entrada cicflow_base_v3 del extractor v4). Recomendador: regla
umbral (el DQN v3 no superó la validación por captura).

Endpoints para:
- Analizar un flujo de red individual (POST /api/traffic/analyze)
- Analizar multiples flujos en batch (POST /api/traffic/analyze-batch)
- Obtener informacion de los modelos ML cargados (GET /api/traffic/model-info)
- Obtener la arquitectura del sistema (GET /api/traffic/architecture)
"""

import json
import logging
import sys
import threading
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

import numpy as np
import pandas as pd
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import settings
from app.services.feature_contract import FeatureContractError
from app.services.feature_contract_v4 import SCHEMA_V4, apply_contract_v4
from app.database import get_db
from app.services.historial import anotar
from app.services import incidentes
from app.services.alert_service import AlertService
from app.utils.error_handling import internal_error, log_internal_error, new_error_id
from app.ml.artifact_integrity import ArtifactIntegrityError
from app.ml.predictor_v4 import MODEL_VERSION, REJECT_LABEL, RUN_ID, PredictorV4
from app.ml.recomendador import ThresholdRecommender

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/traffic", tags=["traffic"])

# ── Recomendador — creado solo desde lifespan() en main.py ───────────────────

def _load_recommender() -> ThresholdRecommender:
    """
    Crea el recomendador de acciones. Llamado una sola vez desde lifespan();
    el resultado se guarda en app.state.recommender.

    Hasta 2026-12 aquí se cargaba el DQN v1.
    La validación del DQN v3 (2026-12-11) lo dejó por debajo del azar (-2,75) y
    al DQN v3 por debajo de la regla umbral; la plataforma usa la regla.
    """
    rec = ThresholdRecommender()
    logger.info("Recomendador activo: %s", rec.policy_id)
    return rec


def _get_recommendation(
    recommender: Optional[ThresholdRecommender],
    malicious_count: int,
    total_flows: int,
    attack_type: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Recomendación del lote, o None si no hay recomendador o ningún flujo
    malicioso. Es informativa: no interviene en la creación de alertas."""
    if recommender is None:
        return None
    try:
        return recommender.recommend(malicious_count, total_flows, attack_type)
    except Exception as e:
        logger.error("Error en el recomendador: %s", e)
        return None


# ── Pesos de confianza: solo modelos supervisados (RF + LGB) ─────────────────
# El Isolation Forest se EXCLUYE del cálculo de confianza. La validación en el
# testbed GothAM mostró que, por domain shift, el IF se invierte en el dominio
# de despliegue: marca ~100% del tráfico benigno como anomalía y ~0.5% del
# tráfico de ataque, quedando anti-correlacionado con la maliciosidad real.
# Incluirlo solo añadía un sesgo constante (inflaba la confianza de los benignos)
# y, con su peso alto en DDoS, demotaba a "unknown" hasta el 74% de los ataques
# correctamente detectados por RF+LGB. El IF se conserva como señal informativa
# independiente (is_anomaly), fuera de la decisión de clasificación.
_RF_WEIGHT: float = 0.5
_LGB_WEIGHT: float = 0.5


# ── Contrato semántico de confianza (v2, Fase 3B) ────────────────────────────
# Versión del contrato que se estampa en los metadatos persistidos, para poder
# distinguir registros nuevos de los históricos sin migrarlos.
CONFIDENCE_SEMANTICS_VERSION = "v2"

# Vocabulario, para que ningún consumidor tenga que adivinar:
#
#   malicious_probability : probabilidad combinada de tráfico MALICIOSO
#                           = 0.5*P_RF(mal) + 0.5*P_LGB(mal). Siempre "hacia
#                           malicioso", independientemente de la clase final.
#   classification_status : clase final BINARIA por regla OR (RF o LGB dicen
#                           malicioso → malicious; ambos benignos → benign).
#   class_confidence      : soporte combinado del ensemble PARA LA CLASE FINAL.
#                           malicious → malicious_probability
#                           benign    → 1 - malicious_probability
#   confidence            : alias LEGADO y ambiguo de malicious_probability.
#
# IMPORTANTE — class_confidence NO es una probabilidad calibrada. La clase final
# se decide por regla OR, no por umbral sobre la probabilidad combinada, así que
# un flujo puede ser "malicious" con class_confidence < 0.5 (un solo modelo lo
# detecta). Es un score de soporte del ensemble, útil para ordenar y para
# triaje, no para interpretarlo como P(clase) bien calibrada.
#
# predictions.l1_<modelo>.confidence NO se toca: sigue siendo la confianza de la
# clase predicha por cada modelo (max de predict_proba). El vector de estado del
# cola de revisión depende de ese campo.


def _apply_weighted_voting(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Calcula la probabilidad combinada de tráfico malicioso de cada flujo usando
    únicamente los modelos supervisados Random Forest y LightGBM, con pesos
    iguales (0.5/0.5).

    Probabilidad hacia malicioso de cada modelo:
      si predijo Malicious → usa su confidence; si predijo Benign → 1 - confidence.

    Escribe:
      - `malicious_probability`: el valor combinado (nombre explícito).
      - `confidence`: alias legado del anterior, conservado por compatibilidad.

    `class_confidence` se deriva después, en `_apply_confidence_threshold`, una
    vez conocida la clase final.

    El Isolation Forest NO entra aquí (ver nota de los pesos arriba); su flag
    is_anomaly se mantiene como dato informativo en `predictions`.
    """
    for r in results:
        preds = r.get("predictions", {})

        rf_pred = preds.get("l1_random_forest", {})
        if "p_malicious" in rf_pred:          # v4-c: probabilidad exacta del modelo
            rf_conf_mal = float(rf_pred["p_malicious"])
        else:
            rf_is_mal = rf_pred.get("label", "Benign") not in ("Benign", "BENIGN")
            rf_raw = rf_pred.get("confidence", 0.5)
            rf_conf_mal = rf_raw if rf_is_mal else (1.0 - rf_raw)

        lgb_pred = preds.get("l1_lightgbm", {})
        if "p_malicious" in lgb_pred:
            lgb_conf_mal = float(lgb_pred["p_malicious"])
        else:
            lgb_is_mal = lgb_pred.get("label", "Benign") not in ("Benign", "BENIGN")
            lgb_raw = lgb_pred.get("confidence", 0.5)
            lgb_conf_mal = lgb_raw if lgb_is_mal else (1.0 - lgb_raw)

        weighted = round(float(_RF_WEIGHT * rf_conf_mal + _LGB_WEIGHT * lgb_conf_mal), 4)

        r["malicious_probability"] = weighted
        # Alias legado y AMBIGUO: se llama "confidence" pero es P(malicioso), no
        # confianza en la clase predicha. Se conserva para no romper clientes
        # existentes. El código nuevo debe usar `malicious_probability` o
        # `class_confidence` según lo que necesite de verdad.
        r["confidence"] = weighted
        r["voting_weights"] = {"rf": _RF_WEIGHT, "lgb": _LGB_WEIGHT}

    return results


def _apply_confidence_threshold(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Clasificación final BINARIA: la decisión OR del ensemble (is_malicious) ES
    la clasificación. Con al menos un modelo supervisado detectando ataque, el
    flujo se marca "malicious"; con ambos en benigno, "benign".

    El umbral de confianza ya NO crea un estado intermedio "unknown" (esquema
    3-way eliminado por decisión de diseño): en detección de intrusos
    el costo de un falso negativo supera al de un falso positivo, y promediar
    probabilidades bajo domain shift silencia al modelo que ve el ataque (caso
    Okiru: RF 0.90 malicioso + LGB 0.90 benigno → combinada ~0.50). Las
    detecciones con confianza combinada < umbral se marcan `low_confidence`
    y van a la cola de revisión del analista (classification_reviews), sin
    retener la decisión binaria.
    """
    threshold = settings.classification_confidence_threshold
    for r in results:
        r["classification_status"] = "malicious" if r.get("is_malicious") else "benign"

        # class_confidence = soporte del ensemble PARA LA CLASE FINAL.
        # No es una probabilidad calibrada: la clase se decide por regla OR.
        mal_prob = r.get("malicious_probability", r.get("confidence", 0.0))
        r["class_confidence"] = round(
            float(mal_prob if r["classification_status"] == "malicious" else 1.0 - mal_prob), 4
        )
        r["confidence_semantics_version"] = CONFIDENCE_SEMANTICS_VERSION

        # low_confidence solo aplica a detecciones: mide si la probabilidad
        # maliciosa que sostiene la detección supera el umbral de confirmación.
        r["low_confidence"] = bool(r.get("is_malicious")) and mal_prob < threshold
        r["confidence_threshold_applied"] = threshold
    return results


def _should_generate_alert(
    db: Session,
    device_id: Optional[int],
    malicious_count: int,
    total_flows: int,
) -> Tuple[bool, str]:
    """
    Evalúa si se debe generar una alerta. DOS estrategias, y solo dos:

    1. **Umbral por lote**: el % malicioso del batch debe alcanzar
       `alert_batch_threshold_pct`.
    2. **Cooldown por dispositivo**: no alertar si ya hubo una alerta reciente
       para ese dispositivo dentro de `alert_cooldown_seconds`.

    EL DQN NO PARTICIPA (Fase 8A). Hasta esta fase existía una tercera estrategia,
    «DQN filter», que suprimía la alerta cuando el agente recomendaba una acción
    de id menor que `alert_dqn_min_action` (cuyo default era 1). Es decir: una
    recomendación de `monitor` impedía que se creara la alerta de ese lote.

    Eso contradecía la decisión de alcance del propietario —el DQN es un
    recomendador informativo y no debe controlar, permitir, impedir ni modificar
    la generación de alertas— y hacía que la detección dependiera de un modelo
    cuya evaluación en holdout reservado resultó peor que la referencia aleatoria
    bajo la matriz de costos v2 (Fase 6B.3).

    **La rama se eliminó, no se desactivó.** No basta con poner
    `alert_dqn_min_action = 0`: mientras el código leyera esa variable, un `.env`
    antiguo podría reactivar el acople. Esta función ya no recibe ni consulta
    nada del DQN, y hay pruebas estructurales que lo verifican.

    La creación de alertas depende exclusivamente de: la detección maliciosa
    RF ∨ LightGBM, el umbral por lote, el cooldown, el flag `generate_alert` del
    endpoint batch y la presencia de `device_id`.

    Args:
        db: Sesión de base de datos.
        device_id: ID del dispositivo.
        malicious_count: Número de flujos maliciosos en el batch.
        total_flows: Número total de flujos en el batch.

    Returns:
        Tupla `(should_alert, reason)` — True si se debe alertar; si no, la razón,
        que solo puede ser el umbral o el cooldown.
    """
    from datetime import datetime, timedelta
    from app.models.alert import Alert

    # ── 1. Umbral mínimo por batch ──────────────────────────────
    threshold = settings.alert_batch_threshold_pct
    if total_flows > 0:
        malicious_pct = (malicious_count / total_flows) * 100
        if malicious_pct < threshold:
            reason = (
                f"Suprimida: {malicious_count}/{total_flows} flujos maliciosos "
                f"({malicious_pct:.1f}%) < umbral {threshold}%"
            )
            logger.info("Alerta suprimida (umbral): %s", reason)
            return False, reason

    # ── 2. Cooldown por dispositivo ─────────────────────────────
    cooldown_secs = settings.alert_cooldown_seconds
    if device_id and cooldown_secs > 0:
        cutoff = datetime.utcnow() - timedelta(seconds=cooldown_secs)
        recent_alert = (
            db.query(Alert)
            .filter(
                Alert.device_id == device_id,
                Alert.alert_type == "malicious_traffic",
                Alert.created_at >= cutoff,
            )
            .first()
        )
        if recent_alert:
            elapsed = (datetime.utcnow() - recent_alert.created_at).total_seconds()
            reason = (
                f"Suprimida: cooldown activo para dispositivo {device_id} "
                f"({elapsed:.0f}s desde última alerta, cooldown={cooldown_secs}s)"
            )
            logger.info("Alerta suprimida (cooldown): %s", reason)
            return False, reason

    # NO hay tercera estrategia. La antigua "DQN filter" se elimino en la Fase 8A:
    # el DQN es un recomendador informativo y no puede impedir una alerta.
    return True, "OK"


# ── Pydantic schemas ────────────────────────────────────────────

class FlowData(BaseModel):
    """Datos de un flujo de red para analisis ML."""
    features: Dict[str, Optional[float]] = Field(
        ...,
        description=(
            "Las 68 caracteristicas del extractor v4 (contrato cicflow_base_v3) con "
            "sus nombres canonicos. El backend calcula las 8 derivadas. Un valor "
            "ausente se envia como null."
        ),
    )
    feature_schema_version: Optional[str] = Field(
        None, description=f"Debe ser '{SCHEMA_V4}' (salida del extractor v4)."
    )
    device_id: Optional[int] = Field(None, description="ID del dispositivo asociado")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None


class BatchFlowData(BaseModel):
    """Multiples flujos de red para analisis batch (un lote: un dispositivo, una ventana)."""
    flows: List[Dict[str, Optional[float]]] = Field(
        ..., description="Lista de diccionarios de caracteristicas (ver FlowData.features)"
    )
    feature_schema_version: Optional[str] = Field(
        None, description=f"Debe ser '{SCHEMA_V4}' (salida del extractor v4)."
    )
    device_id: Optional[int] = Field(None, description="ID del dispositivo asociado")
    generate_alert: bool = Field(
        True,
        description="Generar alerta si se detecta trafico malicioso. "
        "Usar False para sub-batches intermedios de un mismo ciclo de captura.",
    )


# ── Predictor de dos niveles v4-c (lazy singleton) ──────────────

_METRICS_FILE = Path(__file__).resolve().parents[1] / "ml" / "metricas_test_v4c.json"


class TwoLevelPredictor:
    """
    Predictor jerárquico de dos niveles con los modelos v4-c.

    Nivel 1 (binario): Random Forest y LightGBM; regla OR con P >= 0,5 cruda.
    Nivel 2 (familia): LightGBM calibrado, umbral por clase y rechazo
    ("Ataque desconocido"); se informa solo para los flujos maliciosos.
    Isolation Forest: informativo (is_anomaly), fuera de la decisión.

    La carga y la predicción están en `app.ml.predictor_v4.PredictorV4`; esta
    clase adapta la salida al formato de respuesta de la API.
    """

    _instance: Optional["TwoLevelPredictor"] = None
    _lock: threading.Lock = threading.Lock()

    def __init__(self):
        self.engine: Optional[PredictorV4] = None
        self.test_metrics: Dict[str, Any] = {}
        self._loaded = False

    @classmethod
    def get_instance(cls) -> "TwoLevelPredictor":
        # Double-checked locking: evita race condition en primera carga
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        if not cls._instance._loaded:
            with cls._lock:
                if not cls._instance._loaded:
                    cls._instance._load()
        return cls._instance

    def _load(self):
        # Integridad (SHA-256 de los 10 artefactos) ANTES de deserializar; carga
        # atómica: si algo falla, la instancia no cambia.
        engine = PredictorV4(settings.ml_models_path)
        metrics: Dict[str, Any] = {}
        if _METRICS_FILE.is_file():
            metrics = json.loads(_METRICS_FILE.read_text(encoding="utf-8"))
        self.engine, self.test_metrics = engine, metrics
        self._loaded = True
        logger.info("TwoLevelPredictor (v4-c) cargado desde %s", settings.ml_models_path)

    # ── predicción ───────────────────────────────────────────────

    def apply_feature_contract(self, flows: List[Dict[str, Any]], schema_version: Optional[str] = None):
        """Contrato v4: valida el lote y devuelve la matriz n x 76 (FeatureContractError si no cumple)."""
        return apply_contract_v4(flows, self.engine.spec, schema_version)

    def predict_single(self, flow: Dict[str, Any], schema_version: Optional[str] = None) -> Dict[str, Any]:
        contract = self.apply_feature_contract([flow], schema_version)
        result = self._predict_matrix(contract.matrix)[0]
        result["feature_contract"] = contract.summary()
        return result

    def predict_batch(
        self, flows: List[Dict[str, Any]], schema_version: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """`(results, contract_summary)`: el resumen viaja con sus resultados
        (el predictor es un singleton compartido entre peticiones)."""
        contract = self.apply_feature_contract(flows, schema_version)
        return self._predict_matrix(contract.matrix), contract.summary()

    def _predict_matrix(self, X: np.ndarray) -> List[Dict[str, Any]]:
        e = self.engine
        pr = e.predict(X)
        results: List[Dict[str, Any]] = []
        for i in range(X.shape[0]):
            p_rf, p_lgb = float(pr["p_rf"][i]), float(pr["p_lgb"][i])
            is_mal = bool(pr["is_malicious"][i])
            preds: Dict[str, Any] = {
                "l1_random_forest": {
                    "label": "Malicious" if pr["rf_mal"][i] else "Benign",
                    "confidence": max(p_rf, 1.0 - p_rf),
                    "p_malicious": p_rf,
                    "threshold": e.th_rf,
                },
                "l1_lightgbm": {
                    "label": "Malicious" if pr["lgb_mal"][i] else "Benign",
                    "confidence": max(p_lgb, 1.0 - p_lgb),
                    "p_malicious": p_lgb,
                    "threshold": e.th_lgb,
                },
                "l1_isolation_forest": {
                    "is_anomaly": bool(pr["if_anomaly"][i]),
                    "anomaly_score": float(pr["if_score"][i]),
                    "informative_only": True,
                },
            }
            attack_type = None
            if is_mal:
                family = e.classes[int(pr["l2_pred"][i])]
                rejected = bool(pr["l2_rejected"][i])
                attack_type = REJECT_LABEL if rejected else family
                preds["l2_lightgbm"] = {
                    "label": attack_type,
                    "confidence": float(pr["l2_pmax"][i]),
                    "rejected": rejected,
                    "family_before_rejection": family,
                    "rejection_threshold": e.tau,
                }
            results.append({
                "is_malicious": is_mal,
                "is_anomaly": bool(pr["if_anomaly"][i]),
                "attack_type": attack_type,
                "confidence": (max(p_rf, 1 - p_rf) + max(p_lgb, 1 - p_lgb)) / 2,
                "classification_status": "malicious" if is_mal else "benign",
                "model_version": MODEL_VERSION,
                "predictions": preds,
            })
        return results

    # ── info ─────────────────────────────────────────────────────

    def get_model_info(self) -> Dict[str, Any]:
        e = self.engine
        m = self.test_metrics
        return {
            "architecture": "Clasificación jerárquica de dos niveles (v4-c)",
            "run_id": RUN_ID,
            "model_version": MODEL_VERSION,
            "levels": {
                "level1_binary": {
                    "description": (
                        "Benigno o malicioso. Regla OR: malicioso si Random Forest o LightGBM "
                        f"dan P >= {e.th_rf:g} (probabilidad cruda). Isolation Forest solo informa."
                    ),
                    "models_loaded": ["random_forest", "lightgbm", "isolation_forest"],
                    "classes": ["Benign", "Malicious"],
                    "features_count": len(e.spec.model_features),
                    "metrics": m.get("level1_binary", {}),
                },
                "level2_detailed": {
                    "description": (
                        f"Familia de ataque ({len(e.classes)} familias, solo tráfico malicioso). "
                        "LightGBM calibrado con umbral por clase; si la probabilidad máxima es menor "
                        f"que {e.tau:.3f} se informa '{REJECT_LABEL}'."
                    ),
                    "models_loaded": ["lightgbm"],
                    "classes": list(e.classes) + [REJECT_LABEL],
                    "features_count": len(e.spec.model_features),
                    "metrics": m.get("level2_detailed", {}),
                },
            },
            "total_features": len(e.spec.model_features),
            "feature_names": list(e.spec.model_features),
            "input_schema": SCHEMA_V4,
            "input_features": list(e.spec.stored),
            "datasets_used": ["CICIoT2023", "IoT-23", "CIC-UNSW-NB15"],
            "external_validation": m.get("externa", {}),
            "metrics_source": m.get("fuente"),
            "metrics_warning": m.get("advertencia"),
            "artifacts_sha256": e.sha256,
        }

    def get_feature_names(self) -> List[str]:
        return list(self.engine.spec.model_features) if self.engine else []


# ── Dependency ───────────────────────────────────────────────────

def get_predictor() -> TwoLevelPredictor:
    """FastAPI dependency to get the predictor singleton.

    Fase 8B.2R: un fallo de integridad o de carga **no debe** propagar al cliente
    la ruta del artefacto, el hash esperado, el obtenido ni el traceback. Se
    convierte en el contrato publico uniforme (mensaje generico + identificador)
    y el detalle queda solo en el log.
    """
    try:
        return TwoLevelPredictor.get_instance()
    except HTTPException:
        raise
    except ArtifactIntegrityError as e:
        raise internal_error("verificando la integridad de los artefactos ML", e)
    except Exception as e:
        raise internal_error("cargando los modelos de inferencia", e)


def get_predictor_or_none() -> Optional[TwoLevelPredictor]:
    """Dependencia tolerante para endpoints de estado (Fase 8B.3).

    A diferencia de `get_predictor`, **no eleva**: devuelve `None` si el predictor
    no esta disponible, para que un fallo de integridad produzca un estado
    controlado y no un 500 generico. El detalle queda solo en el log.
    """
    try:
        return TwoLevelPredictor.get_instance()
    except Exception as e:
        log_internal_error("estado ML: verificando el predictor", e, new_error_id())
        return None


# ── Validación del dispositivo ───────────────────────────────────

def _require_device(db: Session, device_id: Optional[int]) -> None:
    """404 si se declara un device_id que no existe.

    Antes, un device_id inexistente hacía fallar la inserción por la clave
    foránea y la petición terminaba en un 500 genérico (y el lote quedaba sin
    analizar). Se comprueba antes de predecir, sin efectos en la base de datos.
    """
    if device_id is None:
        return
    from app.models.device import Device
    if db.query(Device.id).filter(Device.id == device_id).first() is None:
        raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")


# ── Persistence helper ────────────────────────────────────────────

def _save_prediction(
    db: Session,
    result: Dict[str, Any],
    device_id: Optional[int] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    features: Optional[Dict[str, float]] = None,
) -> Any:
    """Persist a single ML prediction to the traffic_analysis table."""
    from app.models.traffic_analysis import TrafficAnalysis

    # Extract per-model predictions
    pred_rf = result["predictions"].get("l1_random_forest", {}).get("label")
    pred_lgb = result["predictions"].get("l1_lightgbm", {}).get("label")

    # v4-c: el nivel 2 es solo LightGBM. Si el flujo es malicioso, la columna
    # de LightGBM guarda la familia (o "Ataque desconocido"); la de Random
    # Forest conserva su veredicto del nivel 1.
    if result["is_malicious"]:
        l2_lgb = result["predictions"].get("l2_lightgbm", {}).get("label")
        if l2_lgb:
            pred_lgb = l2_lgb

    classification = result.get("classification_status", "malicious" if result["is_malicious"] else "benign")

    iso_pred = result["predictions"].get("l1_isolation_forest", {})
    anomaly_score_val = iso_pred.get("anomaly_score") if iso_pred else None

    mal_prob = result.get("malicious_probability", result.get("confidence", 0.0))
    class_conf = result.get(
        "class_confidence",
        mal_prob if classification == "malicious" else 1.0 - mal_prob,
    )

    # threat_score sigue midiendo amenaza → se deriva de P(malicioso), no del
    # soporte de la clase (que para un benigno sería alto y no significa amenaza)
    threat = mal_prob * 100 if result["is_malicious"] else 0.0

    analysis = TrafficAnalysis(
        device_id=device_id,
        source_ip=source_ip,
        destination_ip=destination_ip,
        features=features,
        prediction_rf=pred_rf or ("Benign" if not result["is_malicious"] else result.get("attack_type", "Unknown")),
        prediction_lgb=pred_lgb or ("Benign" if not result["is_malicious"] else result.get("attack_type", "Unknown")),
        # v2: guarda el soporte de la clase final. P(malicioso) queda en metadata.
        prediction_confidence=class_conf,
        is_anomaly=result["is_anomaly"],
        anomaly_score=anomaly_score_val,
        classification=classification,
        threat_score=threat,
        model_version=MODEL_VERSION,
        analysis_metadata={
            "attack_type": result.get("attack_type"),
            "predictions": result["predictions"],
            "malicious_probability": mal_prob,
            "class_confidence": class_conf,
            "confidence_semantics_version": CONFIDENCE_SEMANTICS_VERSION,
            # Trazabilidad del contrato de entrada (Fase 4B2)
            "feature_contract": result.get("feature_contract"),
        },
    )
    db.add(analysis)
    db.flush()
    return analysis


def _save_batch_summary(
    db: Session,
    results: List[Dict[str, Any]],
    malicious_count: int,
    anomaly_count: int,
    attack_types: Dict[str, int],
    device_id: Optional[int] = None,
    contract_summary: Optional[Dict[str, Any]] = None,
) -> Any:
    """Persist a batch analysis summary to traffic_analysis table."""
    from app.models.traffic_analysis import TrafficAnalysis

    total = len(results)
    # Esquema binario (2026-07-08): ya no existe el estado "unknown"; el campo
    # se conserva en 0 por compatibilidad con la agregación de datos históricos
    unknown_count = 0

    # v2: el resumen guarda el promedio de class_confidence (soporte de la clase
    # final de cada flujo) y conserva aparte el promedio de P(malicioso).
    avg_class_conf = (
        sum(r.get("class_confidence", 0.0) for r in results) / total if total else 0.0
    )
    avg_mal_prob = (
        sum(r.get("malicious_probability", r.get("confidence", 0.0)) for r in results) / total
        if total else 0.0
    )

    classification = "malicious" if malicious_count > 0 else "benign"

    analysis = TrafficAnalysis(
        device_id=device_id,
        packet_count=total,
        classification=classification,
        prediction_confidence=round(avg_class_conf, 4),
        is_anomaly=anomaly_count > 0,
        threat_score=round(malicious_count / total * 100, 2) if total else 0.0,
        model_version=MODEL_VERSION,
        analysis_metadata={
            "batch": True,
            "total_flows": total,
            "malicious_count": malicious_count,
            "unknown_count": unknown_count,
            "anomaly_count": anomaly_count,
            "attack_types": attack_types,
            "avg_malicious_probability": round(avg_mal_prob, 4),
            "avg_class_confidence": round(avg_class_conf, 4),
            "confidence_semantics_version": CONFIDENCE_SEMANTICS_VERSION,
            # Trazabilidad del contrato de entrada (una sola copia por lote)
            "feature_contract": contract_summary,
        },
    )
    db.add(analysis)
    db.flush()
    return analysis


# ── Classification review helper ──────────────────────────────────

from app.utils.logger import setup_logger

review_logger = setup_logger("classification_review", log_dir="logs")


# Índices de flujo que se guardan por grupo de la cola de revisión.
REVIEW_SAMPLE_INDICES = 20

# Prioridad del motivo primario cuando concurren varios. El desacuerdo entre
# modelos manda: es la señal más accionable para el analista.
_REVIEW_REASON_PRIORITY = (
    "MODEL_DISAGREEMENT",
    "LOW_CONFIDENCE",
    "HIGH_CONFIDENCE_MALICIOUS",
    "BORDERLINE_BENIGN",
)


def _build_review(
    result: Dict[str, Any],
    device_id: Optional[int],
    traffic_analysis_id: Optional[int],
    flow_index: int = 0,
) -> Optional[Any]:
    """
    Evalua si un flujo debe ir a la cola de revision humana.

    No guarda nada: devuelve la fila propuesta (como maximo una por flujo); la
    guardan _flag_for_review (un flujo) o _flag_batch_for_review (un lote,
    agrupando los flujos parecidos). Si concurren varios motivos, todos se
    conservan en review_metadata["reasons"] y el campo `reason` guarda el
    primario segun _REVIEW_REASON_PRIORITY. Antes se creaba una fila por motivo,
    lo que multiplicaba la cola (Fase 3A: un benigno confiado generaba dos).

    Criterios (evaluados sobre class_confidence, no sobre P(malicioso)):
    1. MODEL_DISAGREEMENT       — RF y LightGBM discrepan en L1.
    2. LOW_CONFIDENCE           — el soporte de la clase final es bajo.
    3. HIGH_CONFIDENCE_MALICIOUS— deteccion muy firme (auditoria).
    4. BORDERLINE_BENIGN        — benigno con soporte flojo.

    Retorna un ClassificationReview sin guardar, o None si el flujo no
    requiere revision.
    """
    from app.models.classification_review import ClassificationReview, ReviewReason

    preds = result.get("predictions", {})

    # Extraer predicciones L1 por modelo
    l1_rf = preds.get("l1_random_forest", {})
    l1_lgb = preds.get("l1_lightgbm", {})
    rf_label = l1_rf.get("label", "")
    lgb_label = l1_lgb.get("label", "")
    rf_conf = l1_rf.get("confidence", 0.0)
    lgb_conf = l1_lgb.get("confidence", 0.0)

    classification = result.get(
        "classification_status", "malicious" if result["is_malicious"] else "benign"
    )
    attack_type = result.get("attack_type")
    mal_prob = result.get("malicious_probability", result.get("confidence", 0.0))
    class_conf = result.get(
        "class_confidence",
        mal_prob if classification == "malicious" else 1.0 - mal_prob,
    )

    reasons: List[str] = []
    thresholds: Dict[str, float] = {}
    extra: Dict[str, Any] = {}

    # 1. Desacuerdo entre modelos. La decisión final es binaria (OR), pero el
    #    desacuerdo se audita en la cola de revisión.
    rf_is_mal = rf_label.lower() not in ("benign", "benigno", "")
    lgb_is_mal = lgb_label.lower() not in ("benign", "benigno", "")
    if rf_is_mal != lgb_is_mal:
        reasons.append("MODEL_DISAGREEMENT")
        extra["rf_says"] = "malicious" if rf_is_mal else "benign"
        extra["lgb_says"] = "malicious" if lgb_is_mal else "benign"
        extra["is_anomaly"] = result.get("is_anomaly", False)

    # 2. Soporte bajo PARA LA CLASE FINAL. Antes se comparaba P(malicioso)
    #    contra este umbral, de modo que un benigno con P(mal)=0.05 —es decir,
    #    95% de soporte benigno— se marcaba como "baja confianza".
    if class_conf < settings.review_low_confidence_threshold:
        reasons.append("LOW_CONFIDENCE")
        thresholds["low_confidence"] = settings.review_low_confidence_threshold

    # 3. Malicioso de alta confianza (auditoría)
    if result["is_malicious"] and class_conf >= settings.review_high_confidence_malicious_threshold:
        reasons.append("HIGH_CONFIDENCE_MALICIOUS")
        thresholds["high_confidence_malicious"] = (
            settings.review_high_confidence_malicious_threshold
        )

    # 4. Benigno borderline: solo si la clase final es benigna y su soporte
    #    queda por debajo del umbral correspondiente.
    if classification == "benign" and class_conf < settings.review_borderline_benign_threshold:
        reasons.append("BORDERLINE_BENIGN")
        thresholds["borderline_benign"] = settings.review_borderline_benign_threshold

    if not reasons:
        return None

    primary = next((r for r in _REVIEW_REASON_PRIORITY if r in reasons), reasons[0])

    meta: Dict[str, Any] = {
        "reasons": reasons,
        "primary_reason": primary,
        "malicious_probability": mal_prob,
        "class_confidence": class_conf,
        "confidence_semantics_version": CONFIDENCE_SEMANTICS_VERSION,
        "flow_index": flow_index,
        "flow_count": 1,
        "predictions": preds,
        "thresholds": thresholds,
    }
    meta.update(extra)

    return ClassificationReview(
        traffic_analysis_id=traffic_analysis_id,
        device_id=device_id,
        reason=ReviewReason(primary),
        prediction_rf=rf_label,
        prediction_lgb=lgb_label,
        confidence_rf=rf_conf,
        confidence_lgb=lgb_conf,
        overall_confidence=class_conf,
        final_classification=classification,
        attack_type=attack_type,
        review_metadata=meta,
    )

def _store_review(db: Session, review: Any) -> None:
    """Guarda una fila de la cola y la anota en el log."""
    db.add(review)
    meta = review.review_metadata
    review_logger.info(
        "Flagged: primary=%s reasons=%s classification=%s attack=%s "
        "class_conf=%.3f mal_prob=%.3f rf=%s lgb=%s flow=%d flows=%d",
        meta["primary_reason"], "|".join(meta["reasons"]), review.final_classification,
        review.attack_type, review.overall_confidence, meta["malicious_probability"],
        review.prediction_rf, review.prediction_lgb, meta["flow_index"], meta["flow_count"],
    )


def _flag_for_review(
    db: Session,
    result: Dict[str, Any],
    device_id: Optional[int],
    traffic_analysis_id: Optional[int],
    flow_index: int = 0,
) -> Optional[Any]:
    """Evalua UN flujo y, si procede, guarda su fila en la cola de revision."""
    review = _build_review(result, device_id, traffic_analysis_id, flow_index)
    if review is not None:
        _store_review(db, review)
    return review


def _flag_batch_for_review(
    db: Session,
    results: List[Dict[str, Any]],
    device_id: Optional[int],
    traffic_analysis_id: Optional[int],
) -> int:
    """
    Evalua un batch y crea UNA fila por grupo de flujos parecidos: mismos
    motivos, misma clasificacion y mismo tipo de ataque. Un ataque de 10.000
    flujos deja unas pocas filas y no miles.

    La fila describe el flujo con menos soporte del grupo (el mas dudoso);
    review_metadata["flow_count"] dice cuantos flujos representa y
    "flow_indices" guarda los primeros REVIEW_SAMPLE_INDICES.

    Retorna el numero de FILAS creadas.
    """
    grupos: Dict[Any, Dict[str, Any]] = {}
    for idx, r in enumerate(results):
        try:
            review = _build_review(r, device_id, traffic_analysis_id, flow_index=idx)
            if review is None:
                continue
            clave = (
                tuple(review.review_metadata["reasons"]),
                review.final_classification,
                review.attack_type,
            )
            g = grupos.setdefault(clave, {"review": review, "n": 0, "indices": []})
            g["n"] += 1
            if len(g["indices"]) < REVIEW_SAMPLE_INDICES:
                g["indices"].append(idx)
            if review.overall_confidence < g["review"].overall_confidence:
                g["review"] = review
        except Exception as e:
            logger.error("Error flagging flow for review: %s", e)

    for g in grupos.values():
        g["review"].review_metadata.update(flow_count=g["n"], flow_indices=g["indices"])
        _store_review(db, g["review"])
    review_count = len(grupos)
    if review_count > 0:
        try:
            db.flush()
        except Exception as e:
            logger.error("Error flushing review records: %s", e)
    return review_count


# ── Endpoints ────────────────────────────────────────────────────

@router.post("/analyze")
def analyze_single_flow(
    request: Request,
    payload: FlowData,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    predictor: TwoLevelPredictor = Depends(get_predictor),
) -> Dict[str, Any]:
    """
    Analiza un unico flujo de red usando el pipeline ML de dos niveles.

    Si el trafico es detectado como malicioso, se crea una alerta
    automaticamente (con notificacion y recomendacion asociadas).
    """
    _require_device(db, payload.device_id)
    try:
        result = predictor.predict_single(
            payload.features, payload.feature_schema_version
        )
        _apply_weighted_voting([result])
        _apply_confidence_threshold([result])

        # Persist prediction to traffic_analysis table
        analysis_id = None
        try:
            saved = _save_prediction(
                db, result, payload.device_id,
                payload.source_ip, payload.destination_ip, payload.features,
            )
            analysis_id = saved.id
        except Exception as e:
            logger.error("Error persisting traffic analysis: %s", e)

        # Cola de revisión: misma evaluación que en batch (Fase 3B). Antes el
        # endpoint individual no creaba revisiones y el batch sí, de modo que el
        # mismo flujo daba resultados distintos según por dónde entrara.
        review_count = 0
        try:
            review = _flag_for_review(
                db, result, payload.device_id, analysis_id, flow_index=0
            )
            if review is not None:
                review_count = 1
                db.flush()
        except Exception as e:
            logger.error("Error flagging flow for review: %s", e)

        # Recomendación (regla umbral) sobre el "lote" de un flujo. INFORMATIVA:
        # se devuelve y se adjunta a la alerta, pero NO decide si se crea.
        recommendation = None
        if result["is_malicious"]:
            recommendation = _get_recommendation(
                getattr(request.app.state, "recommender", None), 1, 1, result.get("attack_type")
            )

        # Evaluar si se debe generar alerta: umbral + cooldown; el recomendador no participa
        alert_info = None
        alert_suppressed = None
        if result["is_malicious"] and payload.device_id:
            mal_count = 1  # Single flow
            should_alert, suppress_reason = _should_generate_alert(
                db, payload.device_id, mal_count, 1
            )

            if should_alert:
                try:
                    attack_type = result.get("attack_type", "Unknown")
                    rec_action = recommendation["action"] if recommendation else "N/A"
                    rec_reasoning = recommendation["reasoning"] if recommendation else ""
                    alert_service = AlertService(db, background_tasks)
                    alert, estado = incidentes.registrar(
                        alert_service,
                        device_id=payload.device_id,
                        title=f"Actividad sospechosa en una conexión ({attack_type})",
                        description=(
                            f"El sistema ML detecto trafico malicioso.\n"
                            f"Tipo de ataque (L2): {attack_type}\n"
                            f"Probabilidad de trafico malicioso: "
                            f"{result['malicious_probability']:.2%}\n"
                            f"Anomalia detectada: {'Si' if result['is_anomaly'] else 'No'}\n"
                            f"Accion sugerida (requiere aprobacion humana): {rec_action}\n"
                            f"Razon: {rec_reasoning}"
                        ),
                        metadata={
                            "source": "ml_traffic_analysis",
                            "attack_type": attack_type,
                            "confidence": result["confidence"],
                            "malicious_probability": result["malicious_probability"],
                            "class_confidence": result["class_confidence"],
                            "confidence_semantics_version": CONFIDENCE_SEMANTICS_VERSION,
                            "is_anomaly": result["is_anomaly"],
                            "source_ip": payload.source_ip,
                            "destination_ip": payload.destination_ip,
                            "predictions": result["predictions"],
                            "model_version": MODEL_VERSION,
                            "recommendation": recommendation,
                        },
                    )
                    alert_info = {
                        "alert_id": alert.id,
                        "severity": alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity),
                        "priority": alert.priority,
                        "repeated": estado == "repetida",
                        "occurrences": alert.occurrences,
                    }
                    if estado == "silenciada":
                        alert_info = None
                        alert_suppressed = (f"Anotada en la alerta {alert.id}, que en casa se marcó como falsa alarma "
                                            f"hace menos de {settings.false_alarm_quiet_hours} h")

                    # Update device risk score after malicious detection
                    try:
                        from app.services.device_service import DeviceService
                        DeviceService(db).update_device_risk_score(payload.device_id)
                    except Exception as e:
                        logger.error("Error updating device risk score: %s", e)

                except Exception as e:
                    logger.error("Error creating alert from traffic analysis: %s", e)
            else:
                alert_suppressed = suppress_reason

        return {
            "status": "success",
            "result": result,
            "recommendation": recommendation,
            "alert": alert_info,
            "alert_suppressed": alert_suppressed,
            "analysis_id": analysis_id,
            "device_id": payload.device_id,
            "review_count": review_count,
        }

    except FeatureContractError as e:
        # Contrato de entrada incumplido: es culpa del cliente, no un fallo del
        # servidor. Se devuelve 422 con la lista exacta de ausentes/inesperadas
        # para que el emisor sepa qué corregir (Fase 4B2).
        logger.warning("Contrato de features incumplido: %s", e.message)
        raise HTTPException(status_code=422, detail=e.to_dict())
    except Exception as e:
        logger.error("Error analyzing traffic flow: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Error procesando análisis de tráfico")


@router.post("/analyze-batch")
def analyze_batch_flows(
    request: Request,
    payload: BatchFlowData,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    predictor: TwoLevelPredictor = Depends(get_predictor),
) -> Dict[str, Any]:
    """
    Analiza multiples flujos de red en batch.

    Retorna resultados individuales y un resumen agregado.
    """
    _require_device(db, payload.device_id)
    try:
        if not payload.flows:
            raise HTTPException(status_code=400, detail="La lista de flujos esta vacia")
        if len(payload.flows) > 10000:
            raise HTTPException(status_code=400, detail="Maximo 10,000 flujos por batch")

        results, contract_summary = predictor.predict_batch(
            payload.flows, payload.feature_schema_version
        )
        results = _apply_weighted_voting(results)
        results = _apply_confidence_threshold(results)

        malicious_count = sum(1 for r in results if r["is_malicious"])
        unknown_count = sum(1 for r in results if r.get("classification_status") == "unknown")
        # benign = flujos donde AMBOS modelos dijeron Benigno (no solapan con malicious)
        benign_count = len(results) - malicious_count
        anomaly_count = sum(1 for r in results if r["is_anomaly"])

        # Aggregate attack types
        attack_types: Dict[str, int] = {}
        for r in results:
            if r["attack_type"]:
                attack_types[r["attack_type"]] = attack_types.get(r["attack_type"], 0) + 1

        # Persist batch summary to traffic_analysis table
        analysis_id = None
        try:
            saved = _save_batch_summary(
                db, results, malicious_count, anomaly_count,
                attack_types, payload.device_id,
                contract_summary=contract_summary,
            )
            analysis_id = saved.id
        except Exception as e:
            logger.error("Error persisting batch analysis: %s", e)

        # Flag flows for classification review
        review_count = 0
        try:
            review_count = _flag_batch_for_review(
                db, results, payload.device_id, analysis_id,
            )
            if review_count > 0:
                logger.info("Classification reviews creados: %d de %d flujos", review_count, len(results))
        except Exception as e:
            logger.error("Error in batch classification review: %s", e)

        # Recomendación del lote (regla umbral sobre la tasa OR del lote). INFORMATIVA:
        # se devuelve y se adjunta a la alerta, pero NO decide si se crea.
        primary_attack = max(attack_types, key=attack_types.get) if attack_types else None
        recommendation = _get_recommendation(
            getattr(request.app.state, "recommender", None),
            malicious_count, len(results), primary_attack,
        )

        # Evaluar si se debe generar alerta: umbral + cooldown; el recomendador no participa
        alert_info = None
        alert_suppressed = None
        if payload.generate_alert and malicious_count > 0 and payload.device_id:
            should_alert, suppress_reason = _should_generate_alert(
                db, payload.device_id, malicious_count, len(results)
            )

            if should_alert:
                try:
                    alert_service = AlertService(db, background_tasks)
                    metadata = {
                        "source": "ml_traffic_analysis_batch",
                        "total_flows": len(results),
                        "malicious_count": malicious_count,
                        "anomaly_count": anomaly_count,
                        "attack_types": attack_types,
                        "primary_attack": primary_attack,
                        "model_version": MODEL_VERSION,
                        "recommendation": recommendation,
                    }
                    alert, estado = incidentes.registrar(
                        alert_service,
                        device_id=payload.device_id,
                        title=incidentes.titulo(metadata),
                        description=incidentes.descripcion(metadata),
                        metadata=metadata,
                    )
                    alert_info = {
                        "alert_id": alert.id,
                        "severity": alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity),
                        "repeated": estado == "repetida",
                        "occurrences": alert.occurrences,
                    }
                    if estado == "silenciada":
                        alert_info = None
                        alert_suppressed = (f"Anotada en la alerta {alert.id}, que en casa se marcó como falsa alarma "
                                            f"hace menos de {settings.false_alarm_quiet_hours} h")

                    # Update device risk score after malicious detection
                    try:
                        from app.services.device_service import DeviceService
                        DeviceService(db).update_device_risk_score(payload.device_id)
                    except Exception as e:
                        logger.error("Error updating device risk score: %s", e)

                except Exception as e:
                    logger.error("Error creating alert from batch analysis: %s", e)
            else:
                alert_suppressed = suppress_reason

        return {
            "status": "success",
            "total": len(results),
            "summary": {
                "malicious_count": malicious_count,
                "benign_count": benign_count,
                "unknown_count": unknown_count,
                "anomaly_count": anomaly_count,
                "malicious_percentage": round(malicious_count / len(results) * 100, 2),
                "attack_types": attack_types,
            },
            "recommendation": recommendation,
            # Una sola copia para todo el lote: no se replica por resultado.
            "feature_contract": contract_summary,
            "results": results,
            "alert": alert_info,
            "alert_suppressed": alert_suppressed,
            "analysis_id": analysis_id,
            "review_count": review_count,
        }

    except HTTPException:
        raise
    except FeatureContractError as e:
        logger.warning("Contrato de features incumplido (batch): %s", e.message)
        raise HTTPException(status_code=422, detail=e.to_dict())
    except Exception as e:
        logger.error("Error in batch traffic analysis: %s", e)
        raise internal_error("Error en analisis batch", e)


@router.get("/model-info")
def get_model_info(
    predictor: TwoLevelPredictor = Depends(get_predictor),
) -> Dict[str, Any]:
    """
    Retorna informacion sobre los modelos ML cargados.

    Incluye: niveles, tipos de modelo, features, metricas de entrenamiento.
    """
    try:
        return predictor.get_model_info()
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Error getting model info: %s", e)
        raise internal_error("Error obteniendo info de modelos", e)


@router.get("/architecture")
def get_system_architecture() -> Dict[str, Any]:
    """
    Retorna la arquitectura completa del sistema de identificacion
    de amenazas y toma de decisiones automatizada.

    Sirve como documentacion viva de la arquitectura.
    """
    return {
        "system_name": "Sistema de Identificacion de Amenazas y Toma de Decisiones Automatizada para IoT",
        "version": "2.0.0",
        "model_version": MODEL_VERSION,
        "pipeline": {
            "description": (
                "Captura -> extractor v4 (flujos) -> contrato cicflow_v4b (76 caracteristicas) -> "
                "nivel 1 (regla OR) -> nivel 2 (familia o ataque desconocido) -> alerta -> "
                "recomendacion para una persona"
            ),
            "stages": [
                {
                    "order": 1,
                    "name": "Captura de trafico",
                    "description": "tcpdump en un punto de la red que vea el trafico de los dispositivos",
                    "output": "PCAP o flujo pcap por tuberia",
                },
                {
                    "order": 2,
                    "name": "Extraccion de flujos",
                    "description": (
                        "extractor v4 (Datasets_IoT/extractor_v4, contrato de salida cicflow_base_v3): "
                        "el mismo extractor que genero los datos de entrenamiento"
                    ),
                    "output": "68 caracteristicas por flujo; el backend calcula 8 derivadas (76)",
                    "features_derived": [
                        "fwd_bwd_byte_ratio", "fwd_bwd_pktrate_diff", "pkt_len_cv", "iat_variability",
                        "flag_intensity", "syn_ack_ratio", "rst_rate", "bytes_per_pkt",
                    ],
                },
                {
                    "order": 3,
                    "name": "Nivel 1 - Clasificacion binaria",
                    "description": "Malicioso si Random Forest o LightGBM dan P >= 0,5 (regla OR)",
                    "models": ["Random Forest", "LightGBM", "Isolation Forest (informativo)"],
                    "classes": ["Benign", "Malicious"],
                    "metrics_test_domain_macro": {"f1_macro": 0.771, "fpr": 0.0195, "fnr": 0.0293},
                },
                {
                    "order": 4,
                    "name": "Nivel 2 - Familia de ataque",
                    "description": (
                        "Solo para trafico malicioso: LightGBM calibrado con umbral por clase y "
                        "rechazo como 'Ataque desconocido'"
                    ),
                    "models": ["LightGBM"],
                    "classes": [
                        "DoS_DDoS", "Reconnaissance", "BruteForce", "Exploit_Injection",
                        "Spoofing_MITM", "Malware_C2", "Fuzzing", REJECT_LABEL,
                    ],
                    "metrics_test_domain_macro": {"f1_macro": 0.532},
                },
                {
                    "order": 5,
                    "name": "Generacion de alertas",
                    "description": (
                        "Alerta si el 50 % o mas de los flujos del lote son maliciosos y no hubo otra "
                        "alerta del dispositivo en los ultimos 15 s"
                    ),
                    "component": "AlertService",
                },
                {
                    "order": 6,
                    "name": "Notificaciones",
                    "description": "NotificationService envia alertas por multiples canales",
                    "component": "NotificationService",
                    "channels": {"CRITICAL_HIGH": ["Telegram", "Email"], "MEDIUM_LOW": ["Email"]},
                },
                {
                    "order": 7,
                    "name": "Recomendacion",
                    "description": (
                        "Regla umbral: aislar si >= 50 % del lote es malicioso; si no, monitorear. "
                        "La decide una persona; la plataforma no ejecuta acciones en la red."
                    ),
                    "component": "ThresholdRecommender + RecommendationService",
                },
            ],
        },
        "ml_components": {
            "classification": {
                "type": "Clasificacion jerarquica de dos niveles",
                "run_id": RUN_ID,
                "training_datasets": ["CICIoT2023", "IoT-23", "CIC-UNSW-NB15"],
                "split": "70/15/15 por grupo de captura; test sellado y abierto una sola vez",
                "total_features": 76,
                "preprocessing": "imputacion por mediana de train (solo Random Forest e Isolation Forest)",
                "external_validation": "Edge-IIoTset FPR 0,99; CIC-ToN-IoT FPR 0,56 (no generaliza a redes no vistas)",
            },
            "recommendation_engine": {
                "type": "Regla umbral",
                "evidence": "Validación cruzada por captura: regla +2,15 frente a DQN v3 -2,38 y azar -2,46",
                "executes_actions": False,
            },
            "risk_scoring": {
                "type": "Scoring de riesgo por dispositivo",
                "component": "DeviceService.calculate_risk_score()",
            },
        },
        "vulnerability_management": {
            "source": "NIST National Vulnerability Database (NVD) REST API v2.0",
            "sync": "Sincronizacion automatica periodica via APScheduler",
            "correlation": "CorrelationService vincula CVEs con dispositivos segun fabricante/modelo",
            "component": "NVDService + CorrelationService",
        },
        "decision_automation": {
            "description": (
                "Automatiza la deteccion, la alerta, la priorizacion y la sugerencia de accion; "
                "la accion sobre la red la decide y la ejecuta una persona"
            ),
            "mechanisms": [
                "Alerta por lote: >= 50 % de flujos maliciosos y 15 s entre alertas del mismo dispositivo",
                "Severidad y prioridad (0-100) segun tipo de dispositivo y contexto",
                "Enrutamiento de notificaciones segun severidad",
                "Sugerencia de accion por regla umbral (aislar o monitorear)",
                "Cola de revision humana para alertas de un solo modelo y confianza baja",
                "Correlacion dispositivo-CVE para evaluar vulnerabilidades",
            ],
            "automated_countermeasures": False,
        },
    }


@router.get("/history")
def get_prediction_history(
    db: Session = Depends(get_db),
    device_id: Optional[int] = None,
    classification: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Dict[str, Any]:
    """
    Retorna el historial de predicciones ML almacenadas.

    Soporta filtros por dispositivo y clasificacion (benign/malicious).
    """
    from app.models.traffic_analysis import TrafficAnalysis

    query = db.query(TrafficAnalysis)

    if device_id is not None:
        query = query.filter(TrafficAnalysis.device_id == device_id)
    if classification:
        query = query.filter(TrafficAnalysis.classification == classification)

    total = query.count()
    records = (
        query.order_by(TrafficAnalysis.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "records": [r.to_dict() for r in records],
    }


@router.get("/health")
def ml_health_check(
    db: Session = Depends(get_db),
    predictor: Optional[TwoLevelPredictor] = Depends(get_predictor_or_none),
) -> Dict[str, Any]:
    # Fase 8B.3: se usa la dependencia tolerante, no la que eleva. Un fallo de
    # integridad debe dar un estado controlado, no un 500 generico.
    """
    Health check de los modelos ML.

    Retorna estado de carga, modelos disponibles, conteo de predicciones
    y timestamp de la ultima prediccion.
    """
    from app.models.traffic_analysis import TrafficAnalysis

    if predictor is None or not getattr(predictor, "_loaded", False):
        return {
            "models_loaded": False,
            "status": "unavailable",
            "integrity": "unverified",
            "detail": "Modelos no disponibles",
        }
    ml_available = True

    total_predictions = db.query(func.count(TrafficAnalysis.id)).scalar() or 0

    last_record = (
        db.query(TrafficAnalysis)
        .order_by(TrafficAnalysis.timestamp.desc())
        .first()
    )
    last_prediction = last_record.timestamp.isoformat() if last_record else None

    return {
        "models_loaded": ml_available,
        "status": "available",
        "integrity": "verified",
        "model_version": MODEL_VERSION,
        "l1_models": ["random_forest", "lightgbm", "isolation_forest"],
        "l2_models": ["lightgbm"],
        "total_features": len(predictor.get_feature_names()),
        "total_predictions": total_predictions,
        "last_prediction": last_prediction,
    }


@router.get("/stats/dashboard")
def get_traffic_dashboard_stats(
    db: Session = Depends(get_db),
    hours: int = Query(24, ge=1, le=720, description="Ventana de análisis en horas"),
) -> Dict[str, Any]:
    """
    Estadísticas agregadas para el panel de tráfico ML del dashboard.

    Retorna timeline por intervalos (hora si <=48h, día si mayor),
    distribución por tipo de ataque y últimas detecciones maliciosas.
    Todo se cuenta en FLUJOS reales (misma semántica que las tarjetas del
    overview): los registros de batch aportan su desglose desde
    analysis_metadata (total_flows/malicious_count/unknown_count).
    """
    from collections import Counter
    from datetime import datetime, timedelta
    from app.models.traffic_analysis import TrafficAnalysis

    cutoff = datetime.utcnow() - timedelta(hours=hours)
    interval = "hour" if hours <= 48 else "day"
    bucket_fmt = "%Y-%m-%dT%H:00" if interval == "hour" else "%Y-%m-%d"

    rows = (
        db.query(
            TrafficAnalysis.timestamp,
            TrafficAnalysis.classification,
            TrafficAnalysis.packet_count,
            TrafficAnalysis.analysis_metadata,
        )
        .filter(TrafficAnalysis.timestamp >= cutoff)
        .all()
    )

    # Conteo en FLUJOS reales: los registros de batch (packet_count no nulo)
    # aportan su desglose desde analysis_metadata; los individuales cuentan 1.
    # Clasificación binaria: los "unknown" históricos cuentan como maliciosos
    # (eran detecciones OR degradadas por baja confianza en el esquema 3-way).
    totals = {"analyzed": 0, "malicious": 0, "benign": 0}
    buckets: Dict[str, Dict[str, int]] = {}
    attack_counter: Counter = Counter()

    for ts, cls, pc, meta in rows:
        meta = meta if isinstance(meta, dict) else {}

        if pc is not None:  # resumen de batch
            flows = meta.get("total_flows") or pc or 0
            malicious = meta.get("malicious_count") or 0
            benign = max(0, flows - malicious)
        else:  # flujo individual
            flows = 1
            malicious = 1 if cls in ("malicious", "unknown") else 0
            benign = 1 - malicious

        key = ts.strftime(bucket_fmt)
        bucket = buckets.setdefault(key, {"malicious": 0, "benign": 0})
        bucket["malicious"] += malicious
        bucket["benign"] += benign
        totals["analyzed"] += flows
        totals["malicious"] += malicious
        totals["benign"] += benign

        if malicious > 0:
            batch_types = meta.get("attack_types")
            if isinstance(batch_types, dict) and batch_types:
                for attack, count in batch_types.items():
                    try:
                        attack_counter[str(attack)] += int(count)
                    except (TypeError, ValueError):
                        attack_counter[str(attack)] += 1
            elif meta.get("attack_type"):
                attack_counter[str(meta["attack_type"])] += 1

    # Eje temporal continuo: rellenar con ceros los intervalos sin actividad
    # (un gráfico de líneas con un solo punto no dibuja nada)
    if interval == "hour":
        step = timedelta(hours=1)
        cursor = cutoff.replace(minute=0, second=0, microsecond=0)
        end = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    else:
        step = timedelta(days=1)
        cursor = cutoff.replace(hour=0, minute=0, second=0, microsecond=0)
        end = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    timeline = []
    while cursor <= end:
        key = cursor.strftime(bucket_fmt)
        counts = buckets.get(key, {"malicious": 0, "benign": 0})
        timeline.append({"period": key, **counts, "total": sum(counts.values())})
        cursor += step

    # Últimas detecciones maliciosas (globales, no limitadas a la ventana,
    # para que la tabla nunca quede vacía si hubo detecciones históricas)
    recent = (
        db.query(TrafficAnalysis)
        .filter(TrafficAnalysis.classification == "malicious")
        .order_by(TrafficAnalysis.timestamp.desc())
        .limit(10)
        .all()
    )

    recent_out = []
    for r in recent:
        meta = r.analysis_metadata if isinstance(r.analysis_metadata, dict) else {}
        batch_types = meta.get("attack_types")
        if isinstance(batch_types, dict) and batch_types:
            top_attack = max(batch_types.items(), key=lambda item: item[1])[0]
            others = len(batch_types) - 1
            attack_label = f"{top_attack} +{others}" if others > 0 else str(top_attack)
            flows = meta.get("total_flows") or r.packet_count or 1
            malicious_flows = meta.get("malicious_count")
        else:
            attack_label = str(meta.get("attack_type") or "Desconocido")
            flows = 1
            malicious_flows = 1

        recent_out.append({
            "id": r.id,
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            "device_id": r.device_id,
            "device_hostname": r.device.hostname if r.device else None,
            "attack_type": attack_label,
            "confidence": r.prediction_confidence,
            "is_anomaly": bool(r.is_anomaly),
            "flows": flows,
            "malicious_flows": malicious_flows,
        })

    return {
        "period_hours": hours,
        "interval": interval,
        "totals": totals,
        "timeline": timeline,
        "attack_types": [
            {"type": attack, "count": count}
            for attack, count in attack_counter.most_common(10)
        ],
        "recent_detections": recent_out,
    }


# ── Classification Review endpoints ────────────────────��─────────


@router.get("/reviews")
def get_classification_reviews(
    db: Session = Depends(get_db),
    reviewed: Optional[bool] = Query(None, description="Filtrar por estado de revision"),
    reason: Optional[str] = Query(None, description="Filtrar por razon (LOW_CONFIDENCE, MODEL_DISAGREEMENT, etc.)"),
    device_id: Optional[int] = Query(None),
    classification: Optional[str] = Query(None, description="Filtrar por clasificacion (benign/malicious)"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Dict[str, Any]:
    """
    Retorna registros de clasificaciones flaggeadas para revision humana.

    Similar al log de revision de un IDS/IPS — permite a un analista
    revisar clasificaciones dudosas o de interes.
    """
    from app.models.classification_review import ClassificationReview, ReviewReason

    query = db.query(ClassificationReview)

    if reviewed is not None:
        query = query.filter(ClassificationReview.reviewed == reviewed)
    if reason:
        try:
            reason_enum = ReviewReason(reason)
            query = query.filter(ClassificationReview.reason == reason_enum)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Razon invalida: {reason}. Opciones: {[r.value for r in ReviewReason]}",
            )
    if device_id is not None:
        query = query.filter(ClassificationReview.device_id == device_id)
    if classification:
        query = query.filter(ClassificationReview.final_classification == classification)

    total = query.count()
    records = (
        query.order_by(ClassificationReview.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    # Resumen por razon
    from sqlalchemy import func as sqlfunc
    summary = dict(
        db.query(ClassificationReview.reason, sqlfunc.count(ClassificationReview.id))
        .group_by(ClassificationReview.reason)
        .all()
    )
    pending = (
        db.query(sqlfunc.count(ClassificationReview.id))
        .filter(ClassificationReview.reviewed == False)
        .scalar() or 0
    )

    return {
        "total": total,
        "pending_review": pending,
        "summary_by_reason": {k.value if hasattr(k, 'value') else k: v for k, v in summary.items()},
        "limit": limit,
        "offset": offset,
        "records": [r.to_dict() for r in records],
    }


class ReviewUpdate(BaseModel):
    analyst_verdict: str = Field(
        ..., description="Veredicto: true_positive, false_positive, uncertain, needs_retrain"
    )
    notes: Optional[str] = Field(None, description="Notas del analista")
    reviewed_by: Optional[str] = Field(None, description="Nombre del analista")


@router.patch("/reviews/{review_id}")
def update_review(
    review_id: int,
    update: ReviewUpdate,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Marca un registro de revision como revisado por un analista.
    """
    from datetime import datetime
    from app.models.classification_review import ClassificationReview

    review = db.query(ClassificationReview).filter(ClassificationReview.id == review_id).first()
    if not review:
        raise HTTPException(status_code=404, detail=f"Review {review_id} no encontrado")

    review.reviewed = True
    review.analyst_verdict = update.analyst_verdict
    review.notes = update.notes
    review.reviewed_by = update.reviewed_by
    review.reviewed_at = datetime.utcnow()
    anotar(db, "revision", f"Se revisó una detección ({update.analyst_verdict})", review_id=review_id)
    db.commit()

    return {"status": "updated", "review": review.to_dict()}

"""
Contrato de entrada de la plataforma con los modelos v4-c (contrato de modelo
`cicflow_v4b`, 76 características).

Qué envía el cliente
--------------------
Por cada flujo, las 68 columnas de características que produce el extractor v4
(`Datasets_IoT/extractor_v4`, contrato de salida `cicflow_base_v3`), con sus
nombres canónicos exactos. El emisor de referencia es
`gotham_integration/enviar_flujos_v4.py`.

Qué hace el backend
-------------------
1. Exige las 68 características guardadas del contrato (lista en
   `contract.json` de la corrida, verificada por SHA-256 al cargar).
2. Admite y DESCARTA dos grupos de nombres conocidos:
   - las 8 derivadas, porque se recalculan siempre aquí;
   - las 10 columnas bulk y subflow que el contrato descarta.
3. Rechaza cualquier otro nombre (HTTP 422). No hay alias: el extractor y los
   modelos usan los mismos nombres. Así se evita que un cliente envíe columnas
   de otro extractor con una semántica distinta (desviación muestral frente a
   poblacional, tasas con duración 0, ventana TCP inicial).
4. Convierte cada valor igual que la caché de entrenamiento
   (`training_v4/cache_v3.build_select` y `lgbdata.to_matrix`):
   - Protocol: entero, o -1 si falta o no es válido;
   - el resto: float32, y lo no finito pasa a NaN;
   - las 8 derivadas se calculan en float32 con las mismas fórmulas
     (`schema.derived_from_matrix`).

La equivalencia exacta con `training_v4/evaluacion_final.Modelos` se comprueba
en `tests/test_unit_predictor_v4.py`.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from app.services.feature_contract import FeatureContractError

SCHEMA_V4 = "cicflow_base_v3"
SUPPORTED_SCHEMAS_V4 = (SCHEMA_V4,)
MODEL_CONTRACT = "cicflow_v4b"
PROTOCOL_SENTINEL = -1

#: Las 8 derivadas, en el orden del contrato (training_v4/schema.DERIVED_FEATURES).
DERIVED_FEATURES = (
    "fwd_bwd_byte_ratio", "fwd_bwd_pktrate_diff", "pkt_len_cv", "iat_variability",
    "flag_intensity", "syn_ack_ratio", "rst_rate", "bytes_per_pkt",
)
DERIVED_FORMULAS = {
    "fwd_bwd_byte_ratio": "TotLen Fwd Pkts / (TotLen Bwd Pkts + 1)",
    "fwd_bwd_pktrate_diff": "Fwd Pkts/s - Bwd Pkts/s",
    "pkt_len_cv": "Pkt Len Std / (Pkt Len Mean + 1)",
    "iat_variability": "Flow IAT Std / (Flow IAT Mean + 1)",
    "flag_intensity": "SYN + FIN + RST + PSH + ACK + ECE + CWE",
    "syn_ack_ratio": "SYN Flag Cnt / (ACK Flag Cnt + 1)",
    "rst_rate": "RST Flag Cnt / (Tot Fwd Pkts + 1)",
    "bytes_per_pkt": "Flow Byts/s / (Flow Pkts/s + 1)",
}
_FLAG_COLUMNS = ("SYN Flag Cnt", "FIN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
                 "ACK Flag Cnt", "ECE Flag Cnt", "CWE Flag Count")


class FeatureContractErrorV4(FeatureContractError):
    """Contrato v4 incumplido. Solo informa nombres de columnas, nunca valores."""

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d["supported_schemas"] = list(SUPPORTED_SCHEMAS_V4)
        return d


@dataclass(frozen=True)
class ContractSpec:
    """Lista de columnas del contrato, leída de `contract.json` de la corrida."""

    stored: tuple                 # 68, en orden
    derived: tuple                # 8, en orden
    categorical: tuple            # ("Protocol",)
    ignored: frozenset            # derivadas + descartadas: se aceptan y se descartan

    @property
    def model_features(self) -> tuple:
        return self.stored + self.derived

    @classmethod
    def from_document(cls, doc: Dict[str, Any]) -> "ContractSpec":
        if doc.get("contract") != MODEL_CONTRACT:
            raise ValueError(f"contract.json no es {MODEL_CONTRACT}: {doc.get('contract')!r}")
        derived = tuple(doc["derived_features"])
        if derived != DERIVED_FEATURES or doc.get("derived_formulas") != DERIVED_FORMULAS:
            raise ValueError("Las derivadas de contract.json no coinciden con las del backend")
        if doc.get("protocol_sentinel") != PROTOCOL_SENTINEL or doc.get("dtype") != "float32":
            raise ValueError("contract.json: centinela de Protocol o dtype inesperados")
        stored = tuple(doc["stored_features"])
        if tuple(doc["final_features"]) != stored + derived or len(stored) != 68:
            raise ValueError("contract.json: final_features no es stored + derived (68 + 8)")
        categorical = tuple(doc["categorical_features"])
        if categorical != ("Protocol",):
            raise ValueError("contract.json: se esperaba Protocol como única categórica")
        ignored = frozenset(derived) | frozenset(doc.get("dropped_columns", {}))
        return cls(stored=stored, derived=derived, categorical=categorical, ignored=ignored)


@dataclass
class ContractResultV4:
    """Resultado de aplicar el contrato a un lote."""

    matrix: np.ndarray                         # n x 76, float32, orden del contrato
    schema_version: str
    n_flows: int
    ignored_columns: List[str] = field(default_factory=list)
    overridden_client_derived: List[str] = field(default_factory=list)
    nan_cells: int = 0

    def summary(self) -> Dict[str, Any]:
        return {
            "feature_schema_version": self.schema_version,
            "model_contract": MODEL_CONTRACT,
            "n_features": int(self.matrix.shape[1]),
            "n_flows": self.n_flows,
            "derived_computed": list(DERIVED_FEATURES),
            "overridden_client_derived": self.overridden_client_derived,
            "ignored_columns": self.ignored_columns,
            "missing_value_cells": self.nan_cells,
        }


def _to_float(value: Any) -> float:
    """None, texto o no finito -> NaN; el resto, float."""
    if value is None or isinstance(value, bool):
        return math.nan
    try:
        f = float(value)
    except (TypeError, ValueError):
        return math.nan
    return f if math.isfinite(f) else math.nan


def _to_protocol(value: Any) -> int:
    """Como `COALESCE(TRY_CAST(x AS SMALLINT), -1)` de la caché."""
    f = _to_float(value)
    if math.isnan(f):
        return PROTOCOL_SENTINEL
    r = round(f)
    return int(r) if -32768 <= r <= 32767 else PROTOCOL_SENTINEL


def derived_from_matrix(X: np.ndarray, stored: Sequence[str]) -> np.ndarray:
    """Copia literal de `training_v4/schema.derived_from_matrix` (float32)."""
    ix = {c: i for i, c in enumerate(stored)}
    g = lambda c: X[:, ix[c]]  # noqa: E731
    out = np.empty((X.shape[0], len(DERIVED_FEATURES)), dtype=np.float32)
    out[:, 0] = g("TotLen Fwd Pkts") / (g("TotLen Bwd Pkts") + 1)
    out[:, 1] = g("Fwd Pkts/s") - g("Bwd Pkts/s")
    out[:, 2] = g("Pkt Len Std") / (g("Pkt Len Mean") + 1)
    out[:, 3] = g("Flow IAT Std") / (g("Flow IAT Mean") + 1)
    out[:, 4] = np.sum([g(c) for c in _FLAG_COLUMNS], axis=0)
    out[:, 5] = g("SYN Flag Cnt") / (g("ACK Flag Cnt") + 1)
    out[:, 6] = g("RST Flag Cnt") / (g("Tot Fwd Pkts") + 1)
    out[:, 7] = g("Flow Byts/s") / (g("Flow Pkts/s") + 1)
    return out


def apply_contract_v4(
    flows: List[Dict[str, Any]],
    spec: ContractSpec,
    schema_version: Optional[str],
) -> ContractResultV4:
    """Valida el lote completo y devuelve la matriz n x 76 del modelo."""
    if schema_version != SCHEMA_V4:
        raise FeatureContractErrorV4(
            f"feature_schema_version debe ser {SCHEMA_V4!r} (salida del extractor v4); "
            f"se recibió {schema_version!r}. Los modelos v4-c no aceptan columnas de "
            "CICFlowMeter ni del conversor antiguo: su semántica es distinta.",
            required_schema=SCHEMA_V4,
        )
    if not flows:
        raise FeatureContractErrorV4("No se recibió ningún flujo.", required_schema=SCHEMA_V4)

    required = set(spec.stored)
    invalid: List[Dict[str, Any]] = []
    ignored_seen: set = set()
    for i, flow in enumerate(flows):
        keys = set(flow)
        missing = sorted(required - keys)
        unexpected = sorted(keys - required - spec.ignored)
        if missing or unexpected:
            if len(invalid) < 20:      # se informan los primeros; basta para corregir
                invalid.append({"flow_index": i, "missing_features": missing,
                                "unexpected_features": unexpected})
            else:
                invalid.append({"flow_index": i})
        ignored_seen |= keys & spec.ignored
    if invalid:
        raise FeatureContractErrorV4(
            f"{len(invalid)} de {len(flows)} flujos no cumplen el contrato {SCHEMA_V4}.",
            required_schema=SCHEMA_V4,
            invalid_flows=[x for x in invalid if "missing_features" in x],
        )

    n, n_stored = len(flows), len(spec.stored)
    X = np.empty((n, len(spec.model_features)), dtype=np.float32)
    cat = {spec.stored.index(c) for c in spec.categorical}
    for j, col in enumerate(spec.stored):
        if j in cat:
            X[:, j] = np.array([_to_protocol(f[col]) for f in flows], dtype=np.float32)
        else:
            X[:, j] = np.array([_to_float(f[col]) for f in flows], dtype=np.float64).astype(np.float32)
    X[:, n_stored:] = derived_from_matrix(X[:, :n_stored], spec.stored)

    return ContractResultV4(
        matrix=X,
        schema_version=SCHEMA_V4,
        n_flows=n,
        ignored_columns=sorted(ignored_seen - set(spec.derived)),
        overridden_client_derived=sorted(ignored_seen & set(spec.derived)),
        nan_cells=int(np.isnan(X[:, :n_stored]).sum()),
    )

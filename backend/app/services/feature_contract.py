"""
Contrato canónico y versionado de características (Fase 4B2).

Implementación ÚNICA de la transformación base → 87 características. Reproduce
exactamente las fórmulas de `Datasets_IoT/unified_iot_pipeline.py::_engineer_features`
(líneas 819-881) sin alterar los modelos ni el vector final.

Motivación — la auditoría de la Fase 4B1 encontró que cada cliente derivaba las
ocho características por su cuenta y ninguna coincidía con el entrenamiento:

    ruta                      enviadas  faltantes  extras
    unified_iot_pipeline           85          2       0   (referencia)
    validate_models                87          0       0
    gotham_sender / demo_batch     84          3       0
    realtime_monitor_v2 / v3       83          7       3

Peor aún, `gotham_sender` y `gotham_demo_batch` emitían los nombres correctos con
valores distintos (`+1e-9` en vez de `+1`, otros denominadores), de modo que el
backend los aceptaba sin objeción. Al centralizar aquí el cálculo, los clientes
dejan de derivar y esa clase de divergencia desaparece.

Versiones de esquema
--------------------
`cicflow_base_v1` : el cliente envía las 77 columnas base numéricas (el CSV de 84
                    del conversor menos identificadores y target). El backend
                    normaliza, calcula las ocho derivadas y alinea a 87.
`model87_v1`      : el cliente envía las 87 ya transformadas. El backend valida
                    nombres y reordena; NO recalcula nada.

Sin versión declarada: solo se acepta una coincidencia exacta con las 87. Un
diccionario incompleto —o vacío— se rechaza con la lista de ausentes.

Alias históricos
----------------
`metadata["final_features"]` contiene las dos formas del mismo concepto:
`Fwd/Bwd Seg Size Avg` (corta) y `Fwd/Bwd Segment Size Avg` (larga). Son alias
semánticamente equivalentes que quedaron separados durante el entrenamiento y se
poblaron de forma distinta según el dataset. Para cualquier CSV del conversor
solo existe la forma corta, así que las largas se rellenan con 0 **como política
de compatibilidad declarada**, nunca como ausencia silenciosa: se reportan en
`ContractResult.compat_zero_filled`.

Unificarlos exigiría cambiar el vector de 87 y por tanto reentrenar: corresponde
a la Fase 5.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

# ── Versiones de esquema ──────────────────────────────────────────────────────
SCHEMA_BASE = "cicflow_base_v1"
SCHEMA_MODEL87 = "model87_v1"
SUPPORTED_SCHEMAS = (SCHEMA_BASE, SCHEMA_MODEL87)

# ── Columnas que nunca son predictoras ────────────────────────────────────────
#: Identificadores y marcas de tiempo. Espejo de ALWAYS_DROP del pipeline.
IDENTIFIER_COLUMNS = (
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp",
    "src_ip", "dst_ip", "src_port", "dst_port", "flow_id", "timestamp",
)
#: Columnas de target/etiqueta.
TARGET_COLUMNS = ("Label", "label", "Attack", "Detailed_Label", "attack")

#: Columnas base que DEBEN llegar. Se conservan explícitamente porque tres de los
#: cuatro clientes las descartaban por error (Fase 4B1).
REQUIRED_BASE_COLUMNS = ("Protocol", "Flow Duration")

#: Nombres de las ocho derivadas canónicas. El backend SIEMPRE las recalcula;
#: si el cliente las envía, se sobrescriben.
DERIVED_FEATURES = (
    "fwd_bwd_byte_ratio",
    "fwd_bwd_pktrate_diff",
    "pkt_len_cv",
    "iat_variability",
    "flag_intensity",
    "syn_ack_ratio",
    "rst_rate",
    "bytes_per_pkt",
)

#: Alias largos que se rellenan con 0 por compatibilidad histórica (ver docstring).
COMPAT_ZERO_FILL = ("Fwd Segment Size Avg", "Bwd Segment Size Avg")

#: Flags que suma `flag_intensity`; hacen falta al menos 4 presentes.
_FLAG_COLUMNS = (
    "SYN Flag Cnt", "FIN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
    "ACK Flag Cnt", "ECE Flag Cnt", "CWE Flag Count",
)
_MIN_FLAGS = 4


class FeatureContractError(ValueError):
    """
    Contrato de entrada incumplido.

    Lleva la versión requerida y las listas de ausentes/inesperadas para que el
    cliente sepa exactamente qué corregir.
    """

    def __init__(
        self,
        message: str,
        *,
        required_schema: Optional[str] = None,
        missing: Optional[Sequence[str]] = None,
        unexpected: Optional[Sequence[str]] = None,
        invalid_flows: Optional[Sequence[Dict[str, Any]]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.required_schema = required_schema
        self.invalid_flows = list(invalid_flows or [])
        # Agregado de todos los flujos, para diagnóstico rápido
        agg_missing, agg_unexpected = set(missing or []), set(unexpected or [])
        for item in self.invalid_flows:
            agg_missing.update(item.get("missing_features", []))
            agg_unexpected.update(item.get("unexpected_features", []))
        self.missing = sorted(agg_missing)
        self.unexpected = sorted(agg_unexpected)

    def to_dict(self) -> Dict[str, Any]:
        """Serializable. NO incluye valores de tráfico: solo nombres de columnas."""
        return {
            "error": "feature_contract_violation",
            "message": self.message,
            "required_schema": self.required_schema,
            "supported_schemas": list(SUPPORTED_SCHEMAS),
            "missing_features": self.missing,
            "unexpected_features": self.unexpected,
            "invalid_flows": self.invalid_flows,
        }


@dataclass
class ContractResult:
    """Resultado de aplicar el contrato a un lote de flujos."""

    frame: pd.DataFrame                       # n_flows x 87, en el orden de metadata
    schema_version: str
    n_flows: int
    derived_computed: List[str] = field(default_factory=list)
    compat_zero_filled: List[str] = field(default_factory=list)
    dropped_columns: List[str] = field(default_factory=list)
    overridden_client_derived: List[str] = field(default_factory=list)
    ignored_client_aliases: List[str] = field(default_factory=list)
    reordered: bool = False

    def summary(self) -> Dict[str, Any]:
        """Resumen serializable para incluir en la respuesta de la API."""
        return {
            "feature_schema_version": self.schema_version,
            "n_features": int(self.frame.shape[1]),
            "n_flows": self.n_flows,
            "derived_computed": self.derived_computed,
            "compat_zero_filled": self.compat_zero_filled,
            "compat_note": (
                "Alias historicos rellenados con 0 por compatibilidad: la metadata "
                "conserva la forma corta y la larga como columnas separadas desde el "
                "entrenamiento. Unificarlas requiere reentrenar (Fase 5)."
            ) if self.compat_zero_filled else None,
            "overridden_client_derived": self.overridden_client_derived,
            "ignored_client_aliases": self.ignored_client_aliases,
            "dropped_columns": self.dropped_columns,
        }


# ── Normalización de nombres ──────────────────────────────────────────────────
# ALCANCE DECLARADO (opción B de la Fase 4B2):
#
#   `cicflow_base_v1` acepta los nombres que produce
#   `Datasets_IoT/pcap_to_cicflowmeter2.py`, que ya emite la forma canónica corta
#   del entrenamiento (se verificó: ninguna de sus 84 columnas necesita renombre).
#
#   Este mapa NO es una réplica completa de
#   `unified_iot_pipeline.HEADER_RENAME_MAP`: es una compatibilidad ACOTADA para
#   variantes largas frecuentes. Un CSV con nomenclatura distinta de la del
#   conversor puede no normalizarse por completo, y en ese caso el contrato lo
#   rechaza con la lista de columnas ausentes en lugar de rellenar en silencio.
#
#   Si dos nombres distintos se normalizan a la misma columna, se rechaza el
#   contrato: una colisión silenciosa descartaría datos sin dejar rastro.
HEADER_RENAME_MAP: Dict[str, str] = {
    "Total Fwd Packet": "Tot Fwd Pkts",
    "Total Bwd packets": "Tot Bwd Pkts",
    "Total Length of Fwd Packet": "TotLen Fwd Pkts",
    "Total Length of Bwd Packet": "TotLen Bwd Pkts",
    "Fwd Packet Length Max": "Fwd Pkt Len Max",
    "Fwd Packet Length Min": "Fwd Pkt Len Min",
    "Fwd Packet Length Mean": "Fwd Pkt Len Mean",
    "Fwd Packet Length Std": "Fwd Pkt Len Std",
    "Bwd Packet Length Max": "Bwd Pkt Len Max",
    "Bwd Packet Length Min": "Bwd Pkt Len Min",
    "Bwd Packet Length Mean": "Bwd Pkt Len Mean",
    "Bwd Packet Length Std": "Bwd Pkt Len Std",
    "Flow Bytes/s": "Flow Byts/s",
    "Flow Packets/s": "Flow Pkts/s",
    "Fwd Header Length": "Fwd Header Len",
    "Bwd Header Length": "Bwd Header Len",
    "Fwd Packets/s": "Fwd Pkts/s",
    "Bwd Packets/s": "Bwd Pkts/s",
    "Packet Length Min": "Pkt Len Min",
    "Packet Length Max": "Pkt Len Max",
    "Packet Length Mean": "Pkt Len Mean",
    "Packet Length Std": "Pkt Len Std",
    "Packet Length Variance": "Pkt Len Var",
    "FIN Flag Count": "FIN Flag Cnt",
    "SYN Flag Count": "SYN Flag Cnt",
    "RST Flag Count": "RST Flag Cnt",
    "PSH Flag Count": "PSH Flag Cnt",
    "ACK Flag Count": "ACK Flag Cnt",
    "URG Flag Count": "URG Flag Cnt",
    "ECE Flag Count": "ECE Flag Cnt",
    "Average Packet Size": "Pkt Size Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts",
    "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts",
    "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "Fwd Act Data Pkts": "Fwd Act Data Pkts",
}


def normalize_column_names(names: Sequence[str]) -> Dict[str, str]:
    """
    Mapea nombres crudos → canónicos: recorta espacios y aplica el mapa acotado.

    Raises:
        FeatureContractError: si dos nombres distintos colisionan en el mismo
            canónico (descartaría una columna sin dejar rastro).
    """
    mapping: Dict[str, str] = {}
    seen: Dict[str, str] = {}
    collisions: List[str] = []
    for raw in names:
        stripped = str(raw).strip()
        canon = HEADER_RENAME_MAP.get(stripped, stripped)
        if canon in seen and seen[canon] != raw:
            collisions.append(f"'{seen[canon]}' y '{raw}' -> '{canon}'")
        seen[canon] = raw
        mapping[raw] = canon
    if collisions:
        raise FeatureContractError(
            "Colision al normalizar nombres de columnas: " + "; ".join(sorted(collisions)),
            required_schema=SCHEMA_BASE,
        )
    return mapping


def normalize_headers(df: pd.DataFrame) -> pd.DataFrame:
    """Recorta espacios y renombra variantes largas a la forma canónica corta."""
    return df.rename(columns=normalize_column_names(list(df.columns)))


def engineer_features(df: pd.DataFrame) -> List[str]:
    """
    Calcula in-place las ocho derivadas canónicas y devuelve las creadas.

    Réplica literal de `unified_iot_pipeline._engineer_features`. Los
    denominadores usan `+ 1` (NO un epsilon): con `+1e-9` un cociente cuyo
    denominador vale 0 se dispara a ~1e9, un outlier extremo frente a la escala
    con la que se ajustó el StandardScaler.
    """
    cols = set(df.columns)
    created: List[str] = []

    if {"TotLen Fwd Pkts", "TotLen Bwd Pkts"} <= cols:
        df["fwd_bwd_byte_ratio"] = df["TotLen Fwd Pkts"] / (df["TotLen Bwd Pkts"] + 1)
        created.append("fwd_bwd_byte_ratio")

    if {"Fwd Pkts/s", "Bwd Pkts/s"} <= cols:
        df["fwd_bwd_pktrate_diff"] = df["Fwd Pkts/s"] - df["Bwd Pkts/s"]
        created.append("fwd_bwd_pktrate_diff")

    if {"Pkt Len Std", "Pkt Len Mean"} <= cols:
        df["pkt_len_cv"] = df["Pkt Len Std"] / (df["Pkt Len Mean"] + 1)
        created.append("pkt_len_cv")

    if {"Flow IAT Std", "Flow IAT Mean"} <= cols:
        df["iat_variability"] = df["Flow IAT Std"] / (df["Flow IAT Mean"] + 1)
        created.append("iat_variability")

    present_flags = [c for c in _FLAG_COLUMNS if c in cols]
    if len(present_flags) >= _MIN_FLAGS:
        df["flag_intensity"] = df[present_flags].sum(axis=1)
        created.append("flag_intensity")

    if {"SYN Flag Cnt", "ACK Flag Cnt"} <= cols:
        df["syn_ack_ratio"] = df["SYN Flag Cnt"] / (df["ACK Flag Cnt"] + 1)
        created.append("syn_ack_ratio")

    if {"RST Flag Cnt", "Tot Fwd Pkts"} <= cols:
        df["rst_rate"] = df["RST Flag Cnt"] / (df["Tot Fwd Pkts"] + 1)
        created.append("rst_rate")

    if {"Flow Byts/s", "Flow Pkts/s"} <= cols:
        df["bytes_per_pkt"] = df["Flow Byts/s"] / (df["Flow Pkts/s"] + 1)
        created.append("bytes_per_pkt")

    return created


# ── Aplicación del contrato ───────────────────────────────────────────────────


def _align(df: pd.DataFrame, final_features: Sequence[str]) -> tuple:
    """Reordena a `final_features`; devuelve el frame y las que faltaban."""
    missing = [c for c in final_features if c not in df.columns]
    for c in missing:
        df[c] = 0.0
    aligned = df.reindex(columns=list(final_features))
    aligned = aligned.apply(pd.to_numeric, errors="coerce")
    aligned = aligned.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return aligned, missing


def _canon_flow(flow: Dict[str, Any]) -> Dict[str, Any]:
    """Normaliza los nombres de UN flujo (strip + mapa acotado)."""
    if not isinstance(flow, dict):
        raise FeatureContractError(
            "Cada flujo debe ser un diccionario de caracteristicas.",
            required_schema=SCHEMA_BASE,
        )
    mapping = normalize_column_names(list(flow.keys()))
    return {mapping[k]: v for k, v in flow.items()}


def _validate_base_flow(flow: Dict[str, Any], expected_base: set) -> tuple:
    """
    Valida UN flujo contra el contrato base.

    Returns:
        (flujo_limpio, missing, unexpected, dropped, overridden, ignored_aliases)
    """
    canon = _canon_flow(flow)

    dropped = [k for k in canon if k in IDENTIFIER_COLUMNS or k in TARGET_COLUMNS]
    overridden = [k for k in canon if k in DERIVED_FEATURES]
    # Los alias largos se IGNORAN aunque el cliente los envíe: en cicflow_base_v1
    # se rellenan siempre con 0 (política de compatibilidad declarada).
    ignored_aliases = [k for k in canon if k in COMPAT_ZERO_FILL]

    clean = {
        k: v for k, v in canon.items()
        if k not in dropped and k not in overridden and k not in ignored_aliases
    }
    received = set(clean)
    return (
        clean,
        sorted(expected_base - received),
        sorted(received - expected_base),
        sorted(dropped),
        sorted(overridden),
        sorted(ignored_aliases),
    )


def _raise_invalid(schema: str, required: str, invalid: List[Dict[str, Any]], total: int):
    raise FeatureContractError(
        f"Contrato '{schema}': {len(invalid)} de {total} flujos incumplen el "
        "contrato. Se rechaza el lote completo sin predecir ni persistir.",
        required_schema=required,
        invalid_flows=invalid,
    )


def apply_contract(
    flows: Sequence[Dict[str, Any]],
    final_features: Sequence[str],
    schema_version: Optional[str] = None,
) -> ContractResult:
    """
    Aplica el contrato de entrada y devuelve las 87 características alineadas.

    Cada flujo se valida INDIVIDUALMENTE antes de construir el DataFrame: un lote
    donde solo el segundo flujo esté incompleto se rechaza entero. Antes, ese
    segundo flujo terminaba como una fila de ceros sin dejar rastro.

    Args:
        flows: lista de diccionarios de un lote.
        final_features: `metadata["final_features"]` — 87 nombres y su orden.
        schema_version: `cicflow_base_v1`, `model87_v1` o None.

    Raises:
        FeatureContractError: con `invalid_flows` indexado por `flow_index`.
    """
    if schema_version is not None and schema_version not in SUPPORTED_SCHEMAS:
        raise FeatureContractError(
            f"feature_schema_version '{schema_version}' no reconocida.",
            required_schema=SCHEMA_BASE,
        )
    if not flows:
        raise FeatureContractError(
            "No se recibio ningun flujo.", required_schema=SCHEMA_BASE
        )

    expected = list(final_features)
    expected_set = set(expected)
    n_flows = len(flows)

    # ── Esquemas que exigen las 87 exactas, flujo a flujo ─────────────
    if schema_version in (None, SCHEMA_MODEL87):
        exact = schema_version is None
        invalid: List[Dict[str, Any]] = []
        cleaned: List[Dict[str, Any]] = []
        all_unexpected: set = set()

        for idx, flow in enumerate(flows):
            if not isinstance(flow, dict):
                invalid.append({"flow_index": idx, "missing_features": sorted(expected_set),
                                "unexpected_features": []})
                continue
            received = set(flow)
            missing = sorted(expected_set - received)
            unexpected = sorted(received - expected_set)
            if missing or (exact and unexpected):
                invalid.append({
                    "flow_index": idx,
                    "missing_features": missing,
                    "unexpected_features": unexpected,
                })
                continue
            all_unexpected.update(unexpected)
            cleaned.append({k: flow[k] for k in expected})

        if invalid:
            _raise_invalid(
                schema_version or "sin version",
                SCHEMA_BASE if exact else SCHEMA_MODEL87,
                invalid, n_flows,
            )

        df = pd.DataFrame(cleaned, columns=expected)
        df = df.apply(pd.to_numeric, errors="coerce")
        df = df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        return ContractResult(
            frame=df,
            schema_version=SCHEMA_MODEL87 if schema_version else "unversioned_exact87",
            n_flows=n_flows,
            dropped_columns=sorted(all_unexpected),
            reordered=True,
        )

    # ── cicflow_base_v1: validar cada flujo, luego derivar ────────────
    expected_base = expected_set - set(DERIVED_FEATURES) - set(COMPAT_ZERO_FILL)

    invalid = []
    cleaned = []
    dropped_all, overridden_all, ignored_all = set(), set(), set()

    for idx, flow in enumerate(flows):
        try:
            clean, missing, unexpected, dropped, overridden, ignored = _validate_base_flow(
                flow, expected_base
            )
        except FeatureContractError as e:
            invalid.append({"flow_index": idx, "missing_features": [],
                            "unexpected_features": [], "detail": e.message})
            continue
        if missing or unexpected:
            invalid.append({
                "flow_index": idx,
                "missing_features": missing,
                "unexpected_features": unexpected,
            })
            continue
        cleaned.append(clean)
        dropped_all.update(dropped)
        overridden_all.update(overridden)
        ignored_all.update(ignored)

    if invalid:
        _raise_invalid(SCHEMA_BASE, SCHEMA_BASE, invalid, n_flows)

    df = pd.DataFrame(cleaned, columns=sorted(expected_base))
    df = df.apply(pd.to_numeric, errors="coerce")
    derived = engineer_features(df)

    aligned, zero_filled = _align(df, expected)

    return ContractResult(
        frame=aligned,
        schema_version=SCHEMA_BASE,
        n_flows=n_flows,
        derived_computed=derived,
        compat_zero_filled=sorted(zero_filled),
        dropped_columns=sorted(dropped_all),
        overridden_client_derived=sorted(overridden_all),
        ignored_client_aliases=sorted(ignored_all),
        reordered=True,
    )

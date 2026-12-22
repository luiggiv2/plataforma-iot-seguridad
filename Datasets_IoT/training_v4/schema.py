"""
Contratos de características del pipeline v4, enchufables por versión.

Hoy existe un contrato: `cicflow_legacy_v4a`, el post-proceso de los CSV legados
(extractor Python `pcap_to_cicflowmeter2.py` y CICFlowMeter Java). Cuando el extractor
nuevo publique `cicflow_base_v3` (v4-b), se registra con `register_contract` y el resto
del pipeline (caché, cuotas, modelos) lo usa por nombre, sin cambios.

Reglas que este módulo hace cumplir
-----------------------------------
1. Cada fuente se normaliza a los nombres canónicos ANTES de unir nada. No existe
   una función que renombre un DataFrame ya concatenado.
2. Los alias largos (`Fwd Segment Size Avg`, `Total Fwd Packet`, ...) se funden en la
   forma corta con `combine_first`/`COALESCE`; nunca quedan como columnas aparte.
3. El esquema de salida es explícito: cada columna lleva su tipo, sea cual sea el
   tipo que tenga en el CSV de origen.
4. `Protocol` es categórica (código IANA). Nunca se imputa por mediana.

Post-proceso v4-a
-----------------
a. Flujos de duración 0: las cuatro tasas pasan a 0 (el extractor Python dividía por
   1e-9 s y producía 1e9-1e11). Se añade `is_single_packet`.
b. Desviaciones: el extractor Python usa `np.std` (poblacional, ddof=0); CICFlowMeter
   Java usa la muestral. Se convierten a muestral con n: std_m = std_p * sqrt(n/(n-1)),
   0 si n < 2. Para longitudes n es el número de paquetes (fwd, bwd o su suma); para
   IAT, el número de intervalos (paquetes - 1). `Pkt Len Var` se multiplica por n/(n-1).
   `Active Std` e `Idle Std` no son convertibles (el CSV no guarda cuántos periodos
   hubo) y se dejan como están: diferencia residual declarada.
c. Columnas retiradas: las 6 de bulk (el extractor Python las deja siempre en 0 y el
   Java las calcula: constantes por fuente) y las 4 de subflow (en Python son copia
   exacta de los totales; en Java tienen otra semántica).
d. Ventana inicial TCP: -1 cuando no aplica (protocolo distinto de TCP, o sin paquetes
   de vuelta), en todas las fuentes. El extractor Python ya lo hacía; el Java ponía 0.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable

import numpy as np
import pandas as pd

IDENTIFIER_COLUMNS = ("Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp")
TARGET_COLUMNS = ("Label", "Detailed_Label")

# Nomenclatura larga de CICFlowMeter -> forma canónica corta (50 equivalencias de v3).
ALIAS_TO_CANONICAL = {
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
    "Fwd Packets/s": "Fwd Pkts/s",
    "Bwd Packets/s": "Bwd Pkts/s",
    "Fwd IAT Total": "Fwd IAT Tot",
    "Bwd IAT Total": "Bwd IAT Tot",
    "FIN Flag Count": "FIN Flag Cnt",
    "SYN Flag Count": "SYN Flag Cnt",
    "RST Flag Count": "RST Flag Cnt",
    "PSH Flag Count": "PSH Flag Cnt",
    "ACK Flag Count": "ACK Flag Cnt",
    "URG Flag Count": "URG Flag Cnt",
    "CWR Flag Count": "CWE Flag Count",
    "ECE Flag Count": "ECE Flag Cnt",
    "Packet Length Min": "Pkt Len Min",
    "Packet Length Max": "Pkt Len Max",
    "Packet Length Mean": "Pkt Len Mean",
    "Packet Length Std": "Pkt Len Std",
    "Packet Length Variance": "Pkt Len Var",
    "Average Packet Size": "Pkt Size Avg",
    "Fwd Header Length": "Fwd Header Len",
    "Bwd Header Length": "Bwd Header Len",
    "Fwd Bytes/Bulk Avg": "Fwd Byts/b Avg",
    "Fwd Packet/Bulk Avg": "Fwd Pkts/b Avg",
    "Fwd Bulk Rate Avg": "Fwd Blk Rate Avg",
    "Bwd Bytes/Bulk Avg": "Bwd Byts/b Avg",
    "Bwd Packet/Bulk Avg": "Bwd Pkts/b Avg",
    "Bwd Bulk Rate Avg": "Bwd Blk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts",
    "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts",
    "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "FWD Init Win Bytes": "Init Fwd Win Byts",
    "Bwd Init Win Bytes": "Init Bwd Win Byts",
    "Fwd Segment Size Avg": "Fwd Seg Size Avg",
    "Bwd Segment Size Avg": "Bwd Seg Size Avg",
    "Avg Fwd Segment Size": "Fwd Seg Size Avg",
    "Avg Bwd Segment Size": "Bwd Seg Size Avg",
}

BASE_COLUMNS_77 = (
    "Protocol", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
    "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
    "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
    "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean", "Flow IAT Std",
    "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot", "Fwd IAT Mean", "Fwd IAT Std",
    "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
    "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s", "Bwd Pkts/s",
    "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std", "Pkt Len Var",
    "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt",
    "URG Flag Cnt", "CWE Flag Count", "ECE Flag Cnt", "Down/Up Ratio", "Pkt Size Avg",
    "Fwd Seg Size Avg", "Bwd Seg Size Avg", "Fwd Byts/b Avg", "Fwd Pkts/b Avg",
    "Fwd Blk Rate Avg", "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
    "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std",
    "Idle Max", "Idle Min",
)

BULK_COLUMNS = ("Fwd Byts/b Avg", "Fwd Pkts/b Avg", "Fwd Blk Rate Avg",
                "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg")
SUBFLOW_COLUMNS = ("Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts")

DROPPED_V4A = {
    **{c: "bulk: el extractor Python lo deja siempre en 0 (X5); el Java lo calcula. Constante por fuente."
       for c in BULK_COLUMNS},
    **{c: "subflow: en el extractor Python es copia exacta de los totales (X6); en Java, otra semántica."
       for c in SUBFLOW_COLUMNS},
}

RATE_COLUMNS = ("Flow Byts/s", "Flow Pkts/s", "Fwd Pkts/s", "Bwd Pkts/s")

# columna de desviación -> (expresión de n en nombres canónicos, es_varianza)
STD_COLUMNS = {
    "Fwd Pkt Len Std": ("fwd", False),
    "Bwd Pkt Len Std": ("bwd", False),
    "Pkt Len Std": ("all", False),
    "Pkt Len Var": ("all", True),
    "Flow IAT Std": ("all_iat", False),
    "Fwd IAT Std": ("fwd_iat", False),
    "Bwd IAT Std": ("bwd_iat", False),
}
STD_NOT_CONVERTIBLE = ("Active Std", "Idle Std")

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

PROTOCOL_SENTINEL = -1
EXTRACTOR_PYTHON = "python_dpkt"
EXTRACTOR_JAVA = "cicflowmeter_java"
EXTRACTOR_SEMANTICS = (EXTRACTOR_PYTHON, EXTRACTOR_JAVA)
#: extractor_v4 (contrato cicflow_base_v3 >= 3.1.0). Lo lee `cache_v3`, no `cache.build_select`.
EXTRACTOR_V4 = "extractor_v4"


class SchemaError(ValueError):
    def __init__(self, message: str, detail: dict | None = None):
        super().__init__(message)
        self.detail = detail or {}


# ── Normalización por fuente ─────────────────────────────────────────────────

def resolve_header(header: list[str]) -> dict[str, list[str]]:
    """
    Para la cabecera de UNA fuente devuelve {canónica: [columnas reales que la aportan]}.
    Canónica primero, alias después. Aborta si falta alguna de las 77 base.
    """
    stripped: dict[str, str] = {}
    for real in header:
        key = str(real).strip()
        if key in stripped:
            raise SchemaError(f"Cabecera con columna repetida: {key!r}", {"column": key})
        stripped[key] = real
    out: dict[str, list[str]] = {}
    for canonical in BASE_COLUMNS_77:
        names = [canonical] + [a for a, c in ALIAS_TO_CANONICAL.items() if c == canonical]
        present = [stripped[n] for n in names if n in stripped]
        if not present:
            raise SchemaError(f"Falta la columna base {canonical!r} (ni forma corta ni alias).",
                              {"missing": canonical})
        out[canonical] = present
    for c in IDENTIFIER_COLUMNS + TARGET_COLUMNS:
        if c not in stripped:
            raise SchemaError(f"Falta la columna {c!r}.", {"missing": c})
        out[c] = [stripped[c]]
    return out


def normalize_source_frame(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normaliza UNA fuente a nombres canónicos (pandas). Los alias se funden con
    `combine_first`. Rechaza DataFrames que ya traen columnas duplicadas: esa es la
    huella de haber concatenado antes de renombrar (el defecto de v2).
    """
    cols = [str(c).strip() for c in df.columns]
    if len(set(cols)) != len(cols):
        dup = sorted({c for c in cols if cols.count(c) > 1})
        raise SchemaError("Columnas duplicadas: normaliza cada fuente antes de unir.", {"dup": dup})
    df = df.copy()
    df.columns = cols
    mapping = resolve_header(cols)
    out = {}
    for canonical in BASE_COLUMNS_77:
        series = None
        for real in mapping[canonical]:
            s = pd.to_numeric(df[real.strip()], errors="coerce")
            series = s if series is None else series.combine_first(s)
        out[canonical] = series
    res = pd.DataFrame(out, index=df.index)
    for c in IDENTIFIER_COLUMNS + TARGET_COLUMNS:
        res[c] = df[c]
    return res


def concat_sources(frames: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Única vía para unir fuentes en pandas: normaliza cada una y solo después concatena."""
    parts = []
    for name, df in frames.items():
        n = normalize_source_frame(df)
        n.insert(0, "dataset", name)
        parts.append(n)
    out = pd.concat(parts, ignore_index=True)
    assert not out.columns.duplicated().any()
    return out


# ── Post-proceso v4-a (pandas; la versión SQL está en `sql_postprocess`) ──────

def _n_for(kind: str, nf, nb):
    if kind == "fwd":
        return nf
    if kind == "bwd":
        return nb
    if kind == "all":
        return nf + nb
    if kind == "all_iat":
        return nf + nb - 1
    if kind == "fwd_iat":
        return nf - 1
    if kind == "bwd_iat":
        return nb - 1
    raise KeyError(kind)


def postprocess_v4a(df: pd.DataFrame, extractor: str) -> pd.DataFrame:
    """Aplica el post-proceso v4-a a un DataFrame ya normalizado (77 base canónicas)."""
    if extractor not in EXTRACTOR_SEMANTICS:
        raise SchemaError(f"Semántica de extractor desconocida: {extractor!r}")
    d = df.copy()
    for c in BASE_COLUMNS_77:
        d[c] = pd.to_numeric(d[c], errors="coerce").astype("float64")
        d.loc[~np.isfinite(d[c]), c] = np.nan
    nf, nb = d["Tot Fwd Pkts"], d["Tot Bwd Pkts"]
    zero_dur = d["Flow Duration"] == 0
    for c in RATE_COLUMNS:
        d.loc[zero_dur, c] = 0.0
    if extractor == EXTRACTOR_PYTHON:
        for c, (kind, is_var) in STD_COLUMNS.items():
            n = _n_for(kind, nf, nb)
            with np.errstate(divide="ignore", invalid="ignore"):
                factor = n / (n - 1)
                factor = factor if is_var else np.sqrt(factor)
            d[c] = np.where(n >= 2, d[c] * factor, 0.0)
    not_tcp = d["Protocol"] != 6
    d.loc[not_tcp, "Init Fwd Win Byts"] = -1.0
    d.loc[not_tcp | (nb == 0), "Init Bwd Win Byts"] = -1.0
    d["is_single_packet"] = ((nf + nb) <= 1).astype("float64")
    return d


def engineer_derived(df: pd.DataFrame) -> pd.DataFrame:
    """Las 8 derivadas, con denominadores +1 (mismas fórmulas que `feature_contract.py`)."""
    d = df.copy()
    d["fwd_bwd_byte_ratio"] = d["TotLen Fwd Pkts"] / (d["TotLen Bwd Pkts"] + 1)
    d["fwd_bwd_pktrate_diff"] = d["Fwd Pkts/s"] - d["Bwd Pkts/s"]
    d["pkt_len_cv"] = d["Pkt Len Std"] / (d["Pkt Len Mean"] + 1)
    d["iat_variability"] = d["Flow IAT Std"] / (d["Flow IAT Mean"] + 1)
    d["flag_intensity"] = d[list(_FLAG_COLUMNS)].sum(axis=1)
    d["syn_ack_ratio"] = d["SYN Flag Cnt"] / (d["ACK Flag Cnt"] + 1)
    d["rst_rate"] = d["RST Flag Cnt"] / (d["Tot Fwd Pkts"] + 1)
    d["bytes_per_pkt"] = d["Flow Byts/s"] / (d["Flow Pkts/s"] + 1)
    return d


def derived_from_matrix(X: np.ndarray, stored: tuple[str, ...]) -> np.ndarray:
    """Derivadas sobre una matriz float32 con las columnas `stored`, sin pasar por pandas."""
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


# ── Contratos ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Contract:
    name: str
    model_schema: str
    stored_features: tuple[str, ...]          # columnas de características en la caché
    derived_features: tuple[str, ...]
    categorical: tuple[str, ...]
    dropped: dict = field(default_factory=dict)
    postprocess: Callable | None = None
    notes: str = ""
    postprocess_doc: dict | None = None      # si no es None, sustituye la descripción del post-proceso v4-a

    @property
    def model_features(self) -> tuple[str, ...]:
        return self.stored_features + self.derived_features

    def document(self) -> dict:
        return {
            "contract": self.name,
            "model_schema": self.model_schema,
            "n_features": len(self.model_features),
            "final_features": list(self.model_features),
            "stored_features": list(self.stored_features),
            "derived_features": list(self.derived_features),
            "derived_formulas": DERIVED_FORMULAS,
            "categorical_features": list(self.categorical),
            "protocol_sentinel": PROTOCOL_SENTINEL,
            "dropped_columns": self.dropped,
            "alias_normalization": ALIAS_TO_CANONICAL,
            "dtype": "float32",
            "postprocess": self.postprocess_doc or {
                "zero_duration_rates": {"columns": list(RATE_COLUMNS), "value": 0.0},
                "std_population_to_sample": {
                    "applies_to_extractor": EXTRACTOR_PYTHON,
                    "columns": {c: {"n": k, "variance": v} for c, (k, v) in STD_COLUMNS.items()},
                    "not_convertible": list(STD_NOT_CONVERTIBLE),
                },
                "init_window": "-1 si Protocol != 6; Init Bwd Win Byts = -1 si Tot Bwd Pkts = 0",
                "added": ["is_single_packet"],
            },
            "notes": self.notes,
        }

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.document(), sort_keys=True, ensure_ascii=False).encode()).hexdigest()


_V4A_STORED = tuple(c for c in BASE_COLUMNS_77 if c not in DROPPED_V4A) + ("is_single_packet",)

CONTRACTS: dict[str, Contract] = {}


def register_contract(contract: Contract) -> Contract:
    if contract.name in CONTRACTS:
        raise SchemaError(f"Contrato ya registrado: {contract.name}")
    if len(set(contract.model_features)) != len(contract.model_features):
        raise SchemaError("El contrato tiene características repetidas.")
    CONTRACTS[contract.name] = contract
    return contract


CICFLOW_LEGACY_V4A = register_contract(Contract(
    name="cicflow_legacy_v4a",
    model_schema="model76_v4a",
    stored_features=_V4A_STORED,
    derived_features=DERIVED_FEATURES,
    categorical=("Protocol",),
    dropped=DROPPED_V4A,
    postprocess=postprocess_v4a,
    notes=("Post-proceso de los CSV legados. Mantiene la longitud de trama del extractor Python "
           "(X2) y la mezcla Python/Java si se incluye CIC-UNSW-NB15. Lo sustituye cicflow_base_v3."),
))

CICFLOW_V4B = register_contract(Contract(
    name="cicflow_v4b",
    model_schema="model76_v4b",
    stored_features=_V4A_STORED,
    derived_features=DERIVED_FEATURES,
    categorical=("Protocol",),
    dropped=DROPPED_V4A,
    postprocess=None,
    postprocess_doc={
        EXTRACTOR_V4: ("ninguno: cicflow_base_v3 ya trae tasas en 0 con duración 0, desviación muestral, "
                       "ventana inicial -1 cuando no aplica e is_single_packet (comprobado en cache_v3)"),
        EXTRACTOR_JAVA: ("CIC-UNSW-NB15: el post-proceso v4-a de CICFlowMeter Java (tasas en 0 con duración 0, "
                         "ventana inicial -1); filas reutilizadas de la caché v4-a"),
        "dropped": "las mismas 10 columnas que v4-a (bulk y subflow), para que v4-a y v4-b solo difieran en los datos",
    },
    notes=("v4-b: mismas 76 características que cicflow_legacy_v4a. IoT-23 y CICIoT2023 salen de extractor_v4 "
           "(cicflow_base_v3 3.1.0, o 3.0.0 sin la regla de SYN) con etiquetas corregidas; CIC-UNSW-NB15 sigue "
           "siendo el CSV de CICFlowMeter Java."),
))

TCP_WINDOW_COLUMNS = ("Init Fwd Win Byts", "Init Bwd Win Byts")

CICFLOW_V4B_SINVENTANA = register_contract(Contract(
    name="cicflow_v4b_sinventana",
    model_schema="model74_v4b_sinventana",
    stored_features=tuple(c for c in _V4A_STORED if c not in TCP_WINDOW_COLUMNS),
    derived_features=DERIVED_FEATURES,
    categorical=("Protocol",),
    dropped={**DROPPED_V4A, **{c: "ablación: ventana TCP inicial, huella del laboratorio (sonda de procedencia de v4-b)"
                               for c in TCP_WINDOW_COLUMNS}},
    postprocess=None,
    postprocess_doc=CICFLOW_V4B.postprocess_doc,
    notes="Ablación de v4-b sin las dos columnas de ventana TCP inicial; mismos datos, partición y configuración.",
))

DEFAULT_CONTRACT = "cicflow_legacy_v4a"


def get_contract(name: str = DEFAULT_CONTRACT) -> Contract:
    if name not in CONTRACTS:
        raise SchemaError(f"Contrato no registrado: {name!r}. Disponibles: {sorted(CONTRACTS)}")
    return CONTRACTS[name]


# ── Generación de SQL (DuckDB) para la caché ─────────────────────────────────

def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def sql_normalize(header: list[str]) -> str:
    """Lista SELECT que lleva una fuente a las 77 base canónicas como DOUBLE finito o NULL."""
    mapping = resolve_header(header)
    parts = []
    for c in BASE_COLUMNS_77:
        casts = [f"TRY_CAST({_q(r)} AS DOUBLE)" for r in mapping[c]]
        expr = casts[0] if len(casts) == 1 else "COALESCE(" + ", ".join(casts) + ")"
        parts.append(f"CASE WHEN isfinite({expr}) THEN {expr} END AS {_q(c)}")
    return ",\n  ".join(parts)


def sql_postprocess(extractor: str) -> dict[str, str]:
    """{columna: expresión SQL} del post-proceso v4-a sobre columnas canónicas DOUBLE."""
    if extractor not in EXTRACTOR_SEMANTICS:
        raise SchemaError(f"Semántica de extractor desconocida: {extractor!r}")
    nf, nb = _q("Tot Fwd Pkts"), _q("Tot Bwd Pkts")
    n_expr = {"fwd": nf, "bwd": nb, "all": f"({nf}+{nb})", "all_iat": f"({nf}+{nb}-1)",
              "fwd_iat": f"({nf}-1)", "bwd_iat": f"({nb}-1)"}
    exprs = {c: _q(c) for c in BASE_COLUMNS_77}
    for c in RATE_COLUMNS:
        exprs[c] = f'CASE WHEN "Flow Duration" = 0 THEN 0.0 ELSE {_q(c)} END'
    if extractor == EXTRACTOR_PYTHON:
        for c, (kind, is_var) in STD_COLUMNS.items():
            n = n_expr[kind]
            f = f"({n}/({n}-1.0))" if is_var else f"sqrt({n}/({n}-1.0))"
            exprs[c] = f"CASE WHEN {n} >= 2 THEN {_q(c)} * {f} WHEN {n} IS NULL THEN NULL ELSE 0.0 END"
    exprs["Init Fwd Win Byts"] = 'CASE WHEN "Protocol" <> 6 THEN -1.0 ELSE "Init Fwd Win Byts" END'
    exprs["Init Bwd Win Byts"] = (f'CASE WHEN "Protocol" <> 6 OR {nb} = 0 THEN -1.0 '
                                  'ELSE "Init Bwd Win Byts" END')
    exprs["is_single_packet"] = f"CASE WHEN ({nf}+{nb}) <= 1 THEN 1.0 ELSE 0.0 END"
    return exprs

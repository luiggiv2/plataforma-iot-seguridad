"""
Apoyo común para las pruebas de la ruta v4-c que NO necesitan los modelos reales.

- `SPEC`: el contrato real (copia de `contract.json` de final_v4c_20261130 en
  `fixtures/contract_v4c.json`), así que las pruebas de endpoint ejercitan el
  contrato de entrada de verdad.
- `V4_FLOW`: un flujo válido (68 columnas) y `SCHEMA`: su versión.
- `FakeEngine`: sustituto de `PredictorV4` con salida controlable por flujo.
- `make_predictor`: un `TwoLevelPredictor` cargado con ese motor.

Las pruebas con los modelos reales están en `test_unit_predictor_v4.py`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Optional

import numpy as np

from app.services.feature_contract_v4 import SCHEMA_V4, ContractSpec

SCHEMA = SCHEMA_V4
SPEC = ContractSpec.from_document(
    json.loads((Path(__file__).resolve().parent / "fixtures" / "contract_v4c.json").read_text())
)
V4_FLOW = {c: (6.0 if c == "Protocol" else 1.0) for c in SPEC.stored}
FAMILIES = ["DoS_DDoS", "Reconnaissance", "BruteForce", "Exploit_Injection",
            "Spoofing_MITM", "Malware_C2", "Fuzzing"]


def payload(features: Optional[dict] = None, **extra) -> dict:
    """Cuerpo de POST /api/traffic/analyze."""
    return {"features": dict(features or V4_FLOW), "feature_schema_version": SCHEMA, **extra}


def batch_payload(n: int, **extra) -> dict:
    """Cuerpo de POST /api/traffic/analyze-batch con n flujos."""
    return {"flows": [dict(V4_FLOW) for _ in range(n)], "feature_schema_version": SCHEMA, **extra}


class FakeEngine:
    """Misma interfaz que `PredictorV4` (spec, umbrales, clases, predict)."""

    th_rf = 0.5
    th_lgb = 0.5
    tau = 0.776198519789968
    classes = FAMILIES
    sha256 = {"models/l1_rf.joblib": "0" * 64}

    def __init__(self, pattern: Iterable[bool] = (False,), family: str = "Reconnaissance",
                 rejected: bool = False, anomaly: Optional[bool] = None,
                 p_mal=(0.9, 0.85), p_ben=(0.05, 0.08)):
        self.spec = SPEC
        self.pattern = list(pattern)
        self.family = FAMILIES.index(family)
        self.rejected = rejected
        self.anomaly = anomaly
        self.p_mal, self.p_ben = p_mal, p_ben
        self.calls = 0

    def predict(self, X: np.ndarray) -> dict:
        self.calls += 1
        n = X.shape[0]
        mal = np.array([self.pattern[i % len(self.pattern)] for i in range(n)], dtype=bool)
        p_rf = np.where(mal, self.p_mal[0], self.p_ben[0]).astype(np.float64)
        p_lgb = np.where(mal, self.p_mal[1], self.p_ben[1]).astype(np.float64)
        anom = mal.copy() if self.anomaly is None else np.full(n, self.anomaly)
        return {
            "p_rf": p_rf, "p_lgb": p_lgb,
            "rf_mal": p_rf >= 0.5, "lgb_mal": p_lgb >= 0.5,
            "is_malicious": (p_rf >= 0.5) | (p_lgb >= 0.5),
            "l2_argmax": np.full(n, self.family, dtype=np.int8),
            "l2_pred": np.full(n, self.family, dtype=np.int8),
            "l2_pmax": np.full(n, 0.5 if self.rejected else 0.95),
            "l2_rejected": np.full(n, self.rejected),
            "if_anomaly": anom,
            "if_score": np.where(anom, -0.7, 0.3),
        }


def make_predictor(pattern: Iterable[bool] = (False,), **kw):
    from app.api.traffic import TwoLevelPredictor

    p = TwoLevelPredictor()
    p.engine = FakeEngine(pattern, **kw)
    p.test_metrics = {"level1_binary": {"regla_or": {"f1_macro": 0.771, "fpr": 0.0195, "fnr": 0.0293}},
                      "level2_detailed": {"lightgbm_familia": {"f1_macro": 0.532}},
                      "fuente": "prueba"}
    p._loaded = True
    return p

"""
Predictor de la plataforma con los modelos v4-c (corrida `final_v4c_20261130`).

Reproduce la configuración operativa sellada antes de abrir el test
(`configuracion_operativa.json`, 2026-11-30):

- **Nivel 1, regla "OR tesis":** el flujo es malicioso si Random Forest o
  LightGBM dan P(malicioso) >= 0,5 con la probabilidad cruda. LightGBM recibe
  la matriz sin transformar; Random Forest, la matriz imputada con las medianas
  de train (`preprocessor.json`).
- **Nivel 2, familia:** LightGBM multiclase con calibración isotónica por
  clase. Decide `argmax(p_calibrada / umbral_de_clase)` y rechaza como
  "ataque desconocido" cuando la probabilidad calibrada máxima es menor que tau.
- **Isolation Forest:** solo informativo; no decide nada.

Antes de deserializar nada se verifica el SHA-256 de cada artefacto contra
`artifacts_manifest.json`. Además, los artefactos que también figuran en la
configuración operativa deben tener allí el mismo SHA-256. El preprocesador se
lee de `preprocessor.json` (medianas en texto) y no de su versión pickle: así
el backend no depende del paquete de entrenamiento ni ejecuta código al
cargarlo. La prueba de equivalencia compara ambos.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict

import numpy as np

from app.ml.artifact_integrity import verify_artifacts
from app.services.feature_contract_v4 import PROTOCOL_SENTINEL, ContractSpec

logger = logging.getLogger(__name__)

RUN_ID = "final_v4c_20261130"
MODEL_VERSION = "v4c_final_20261130"
REJECT_LABEL = "Ataque desconocido"

#: Artefactos que también lleva la configuración operativa con su SHA-256.
_OP_SHA_NAMES = {
    "models/l1_rf.joblib": "l1_rf.joblib",
    "models/l1_lgb.txt": "l1_lgb.txt",
    "models/l2_family_lgb.txt": "l2_family_lgb.txt",
    "models/calibrators.joblib": "calibrators.joblib",
    "thresholds.json": "thresholds.json",
}


class ModelConfigError(RuntimeError):
    """Los artefactos no cuadran entre sí o con la configuración operativa."""


def _lgb_feature_names(features) -> list:
    """Como `training_v4/lgbdata.lgb_feature_names`."""
    names, seen = [], set()
    for i, c in enumerate(features):
        s = re.sub(r"[^0-9A-Za-z_]+", "_", c).strip("_")
        if s in seen:
            s = f"{s}_{i}"
        seen.add(s)
        names.append(s)
    return names


def calibrate_l2_apply(cals: list, P: np.ndarray) -> np.ndarray:
    """Copia literal de `training_v4/train.calibrate_l2_apply`."""
    Q = np.column_stack([P[:, k] if c is None else c.predict(P[:, k]) for k, c in enumerate(cals)])
    s = Q.sum(axis=1, keepdims=True)
    return np.where(s > 0, Q / np.where(s > 0, s, 1), 1.0 / Q.shape[1])


def decide_l2(Q: np.ndarray, thresholds: np.ndarray) -> np.ndarray:
    """Copia literal de `training_v4/train.decide_l2`."""
    return np.argmax(Q / thresholds[None, :], axis=1)


class PredictorV4:
    """Carga verificada y predicción sobre la matriz n x 76 del contrato."""

    def __init__(self, root: Path):
        import joblib
        import lightgbm as lgb

        self.root = Path(root)
        verified = verify_artifacts(self.root)
        manifest_sha = self._manifest_sha()

        def read_json(rel: str) -> Dict[str, Any]:
            return json.loads(verified[rel].read_text(encoding="utf-8"))

        # ── configuración operativa ──────────────────────────────────
        self.op = read_json("configuracion_operativa.json")
        if self.op.get("run_id") != RUN_ID or self.op["l1"]["regla"] != "or_tesis":
            raise ModelConfigError("configuracion_operativa.json no es la de final_v4c (regla OR)")
        for rel, name in _OP_SHA_NAMES.items():
            if self.op["sha256"].get(name) != manifest_sha[rel]:
                raise ModelConfigError(f"{rel}: el SHA-256 del manifiesto no es el de la configuración operativa")
        self.th_rf = float(self.op["l1"]["random_forest"]["umbral"])
        self.th_lgb = float(self.op["l1"]["lightgbm"]["umbral"])

        # ── contrato y preprocesador ─────────────────────────────────
        self.spec = ContractSpec.from_document(read_json("contract.json"))
        pre = read_json("models/preprocessor.json")
        if pre.get("contract") != "cicflow_v4b" or tuple(pre["final_features"]) != self.spec.model_features \
                or pre.get("fitted_on") != "train":
            raise ModelConfigError("preprocessor.json no corresponde al contrato o no se ajustó con train")
        self.medians = np.array([pre["medians"][f] for f in self.spec.model_features], dtype=np.float32)
        self.cat_idx = [self.spec.model_features.index(c) for c in self.spec.categorical]
        self.num_idx = [i for i in range(len(self.spec.model_features)) if i not in self.cat_idx]

        # ── clases y umbrales de L2 ──────────────────────────────────
        self.classes = list(read_json("classes.json")["l2_family"])
        th = read_json("thresholds.json")["l2_family"]
        self.th_l2 = np.array([th["por_clase"][c] for c in self.classes], dtype=np.float64)
        self.tau = float(th["rechazo_prob_maxima"])
        op2 = self.op["l2_familia"]
        if dict(zip(self.classes, self.th_l2.tolist())) != op2["umbrales_por_clase"] \
                or self.tau != op2["rechazo"]["umbral_prob_maxima"]:
            raise ModelConfigError("thresholds.json no coincide con la configuración operativa")

        # ── modelos (rutas ya verificadas) ───────────────────────────
        threads = max(1, min(4, os.cpu_count() or 1))
        self.threads = threads
        self.lgb1 = lgb.Booster(model_file=str(verified["models/l1_lgb.txt"]))
        self.l2 = lgb.Booster(model_file=str(verified["models/l2_family_lgb.txt"]))
        self.rf = joblib.load(verified["models/l1_rf.joblib"])
        self.rf.n_jobs = threads
        self.iforest = joblib.load(verified["models/l1_iforest.joblib"])
        self.cals = joblib.load(verified["models/calibrators.joblib"])["l2_family_lgb"]

        names = _lgb_feature_names(self.spec.model_features)
        if self.lgb1.feature_name() != names or self.l2.feature_name() != names:
            raise ModelConfigError("Los LightGBM no usan las características del contrato")
        if self.rf.n_features_in_ != len(names) or self.iforest.n_features_in_ != len(names):
            raise ModelConfigError("Random Forest o Isolation Forest no tienen 76 entradas")
        if self.l2.num_model_per_iteration() != len(self.classes) or len(self.cals) != len(self.classes):
            raise ModelConfigError("L2 o sus calibradores no cuadran con las clases")
        self.rf_pos = list(self.rf.classes_).index(1)
        self.sha256 = manifest_sha
        logger.info("PredictorV4 cargado: %s (%d artefactos verificados)", RUN_ID, len(verified))

    @staticmethod
    def _manifest_sha() -> Dict[str, str]:
        from app.ml.artifact_integrity import load_manifest
        return {a["relative_path"]: a["sha256"] for a in load_manifest()["artifacts"]}

    # ── preprocesado (copia de training_v4/preprocess.PreprocessorV4.transform) ──
    def transform(self, X: np.ndarray) -> np.ndarray:
        out = X.astype(np.float32, copy=True)
        for j in self.num_idx:
            col = out[:, j]
            bad = ~np.isfinite(col)
            if bad.any():
                col[bad] = self.medians[j]
        for j in self.cat_idx:
            col = out[:, j]
            bad = ~np.isfinite(col) | (col < 0) | (col > 255)
            if bad.any():
                col[bad] = PROTOCOL_SENTINEL
        return out

    # ── predicción ───────────────────────────────────────────────────
    def predict(self, X: np.ndarray) -> Dict[str, np.ndarray]:
        """Mismas salidas que `evaluacion_final.Modelos.predict`, más la regla OR,
        el rechazo y el Isolation Forest."""
        Xt = self.transform(X)
        p_lgb = self.lgb1.predict(X, num_threads=self.threads).astype(np.float64)
        p_rf = self.rf.predict_proba(Xt)[:, self.rf_pos].astype(np.float64)
        P = self.l2.predict(X, num_threads=self.threads)
        Q = calibrate_l2_apply(self.cals, P)
        l2_pmax = Q.max(axis=1).astype(np.float64)
        return {
            "p_lgb": p_lgb,
            "p_rf": p_rf,
            "rf_mal": p_rf >= self.th_rf,
            "lgb_mal": p_lgb >= self.th_lgb,
            "is_malicious": (p_rf >= self.th_rf) | (p_lgb >= self.th_lgb),
            "l2_argmax": np.argmax(P, axis=1).astype(np.int8),
            "l2_pred": decide_l2(Q, self.th_l2).astype(np.int8),
            "l2_pmax": l2_pmax,
            "l2_rejected": l2_pmax < self.tau,
            "if_anomaly": self.iforest.predict(Xt) == -1,
            "if_score": self.iforest.score_samples(Xt).astype(np.float64),
        }

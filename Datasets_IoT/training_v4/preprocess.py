"""
Preprocesador v4: todo se ajusta EXCLUSIVAMENTE con train.

* Imputación por mediana de train para las columnas continuas (NaN e infinitos).
* `Protocol` es categórica: nunca se imputa por mediana; lo no válido va al centinela -1.
* Sin escalador: todos los modelos de v4 son de árboles. Si un modelo futuro lo
  necesita, se añade aquí y se ajusta con train.

`fit` exige declarar la partición y se niega a ajustar con otra que no sea "train".
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np

from . import guard, schema


class PreprocessorV4:
    def __init__(self, contract_name: str = schema.DEFAULT_CONTRACT):
        self.contract_name = contract_name
        c = schema.get_contract(contract_name)
        self.features = list(c.model_features)
        self.cat_idx = [self.features.index(f) for f in c.categorical]
        self.num_idx = [i for i in range(len(self.features)) if i not in self.cat_idx]
        self.medians_: np.ndarray | None = None
        self.fitted_on_: str | None = None
        self.n_fit_: int = 0

    def fit(self, X: np.ndarray, partition: str) -> "PreprocessorV4":
        if partition != "train":
            raise ValueError(f"El preprocesador solo se ajusta con train (recibió {partition!r}).")
        A = np.where(np.isfinite(X), X, np.nan)
        with np.errstate(all="ignore"):
            med = np.nanmedian(A, axis=0)
        med = np.where(np.isfinite(med), med, 0.0).astype(np.float32)
        med[self.cat_idx] = schema.PROTOCOL_SENTINEL      # nunca se usa como mediana
        self.medians_, self.fitted_on_, self.n_fit_ = med, partition, int(X.shape[0])
        return self

    def transform(self, X: np.ndarray, inplace: bool = False) -> np.ndarray:
        if self.medians_ is None:
            raise RuntimeError("PreprocessorV4.fit() debe llamarse antes que transform().")
        if X.shape[1] != len(self.features):
            raise ValueError(f"Se esperaban {len(self.features)} características y llegaron {X.shape[1]}.")
        out = X if inplace else X.astype(np.float32, copy=True)
        for j in self.num_idx:
            col = out[:, j]
            bad = ~np.isfinite(col)
            if bad.any():
                col[bad] = self.medians_[j]
        for j in self.cat_idx:
            col = out[:, j]
            bad = ~np.isfinite(col) | (col < 0) | (col > 255)
            if bad.any():
                col[bad] = schema.PROTOCOL_SENTINEL
        return out

    def save(self, directory: Path) -> None:
        d = guard.safe_mkdir(directory)
        joblib.dump(self, guard.assert_writable(d / "preprocessor.joblib"))
        guard.safe_write_text(d / "preprocessor.json", json.dumps({
            "contract": self.contract_name, "final_features": self.features, "fitted_on": self.fitted_on_,
            "n_rows_fit": self.n_fit_, "imputation": "mediana de train (continuas)",
            "protocol": "categórica; centinela -1; nunca mediana",
            "scaler": None, "medians": dict(zip(self.features, map(float, self.medians_))),
        }, indent=1, ensure_ascii=False))

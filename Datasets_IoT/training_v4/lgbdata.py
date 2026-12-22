"""
Acceso por lotes a una muestra Parquet, para LightGBM y para matrices acotadas.

`ParquetSequence` implementa `lgb.Sequence`: LightGBM pide primero unas filas sueltas
(para calcular los bins) y después recorre la secuencia por lotes. Solo hay en memoria
unos pocos grupos de filas del Parquet a la vez; la matriz float32 completa no existe
nunca. Lo que LightGBM guarda es su versión binned (1 byte por celda).
"""

from __future__ import annotations

import re
from collections import OrderedDict
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pyarrow.parquet as pq

from . import schema


def to_matrix(table, contract: schema.Contract) -> np.ndarray:
    """Tabla Arrow con las columnas guardadas -> matriz float32 (n, n_features) del modelo."""
    n = table.num_rows
    stored = contract.stored_features
    X = np.empty((n, len(contract.model_features)), dtype=np.float32)
    for j, c in enumerate(stored):
        col = table.column(c).to_numpy(zero_copy_only=False)
        X[:, j] = col.astype(np.float32, copy=False)
    if contract.derived_features:
        X[:, len(stored):] = schema.derived_from_matrix(X[:, :len(stored)], stored)
    return X


def lgb_feature_names(contract: schema.Contract) -> list[str]:
    """Nombres sin caracteres especiales (LightGBM no admite JSON especial en los nombres)."""
    names, seen = [], set()
    for i, c in enumerate(contract.model_features):
        s = re.sub(r"[^0-9A-Za-z_]+", "_", c).strip("_")
        if s in seen:
            s = f"{s}_{i}"
        seen.add(s)
        names.append(s)
    return names


class ParquetSequence(lgb.Sequence):
    def __init__(self, path: str | Path, contract: schema.Contract, *, rows: np.ndarray | None = None,
                 limit: int | None = None, batch_size: int = 65536, cache_groups: int = 3):
        self.path = str(path)
        self.contract = contract
        self.batch_size = int(batch_size)
        self._pf = pq.ParquetFile(self.path)
        md = self._pf.metadata
        self._starts = np.cumsum([0] + [md.row_group(i).num_rows for i in range(md.num_row_groups)])
        total = int(self._starts[-1])
        if rows is None:
            self._rows = None
            self._n = total if limit is None else min(int(limit), total)
        else:
            rows = np.asarray(rows, dtype=np.int64)
            if limit is not None:
                rows = rows[:limit]
            if len(rows) and (np.any(np.diff(rows) <= 0) or rows[-1] >= total):
                raise ValueError("`rows` debe ser creciente y estar dentro del archivo")
            self._rows, self._n = rows, len(rows)
        self._cache: OrderedDict[int, np.ndarray] = OrderedDict()
        self._cache_groups = cache_groups
        self._cols = list(contract.stored_features)

    def __len__(self) -> int:
        return self._n

    def _group(self, g: int) -> np.ndarray:
        if g in self._cache:
            self._cache.move_to_end(g)
            return self._cache[g]
        X = to_matrix(self._pf.read_row_group(g, columns=self._cols), self.contract)
        self._cache[g] = X
        while len(self._cache) > self._cache_groups:
            self._cache.popitem(last=False)
        return X

    def _fetch(self, phys: np.ndarray) -> np.ndarray:
        out = np.empty((len(phys), len(self.contract.model_features)), dtype=np.float32)
        g = np.searchsorted(self._starts, phys, side="right") - 1
        for gi in np.unique(g):
            m = g == gi
            out[m] = self._group(int(gi))[phys[m] - self._starts[gi]]
        return out

    def __getitem__(self, idx):
        if isinstance(idx, (int, np.integer)):
            i = int(idx)
            if i < 0:
                i += self._n
            p = i if self._rows is None else int(self._rows[i])
            g = int(np.searchsorted(self._starts, p, side="right") - 1)
            # LightGBM exige float64 en las filas sueltas del muestreo de bins
            return self._group(g)[p - self._starts[g]].astype(np.float64)
        if isinstance(idx, slice):
            ids = np.arange(*idx.indices(self._n), dtype=np.int64)
        else:
            ids = np.asarray(idx, dtype=np.int64)
        return self._fetch(ids if self._rows is None else self._rows[ids])


def read_columns(path: str | Path, columns: list[str], limit: int | None = None):
    """Columnas ligeras (etiquetas, pesos, grupos) como DataFrame de pandas."""
    t = pq.read_table(str(path), columns=columns)
    if limit is not None:
        t = t.slice(0, limit)
    return t.to_pandas()


def load_matrix(path: str | Path, contract: schema.Contract, *, rows: np.ndarray | None = None,
                limit: int | None = None, max_gib: float = 3.0) -> np.ndarray:
    """Matriz float32 en memoria, con un tope explícito de tamaño (para RF, IF y validación)."""
    seq = ParquetSequence(path, contract, rows=rows, limit=limit)
    need = len(seq) * len(contract.model_features) * 4 / 2**30
    if need > max_gib:
        raise MemoryError(f"La matriz pedida ocupa {need:.2f} GiB (> {max_gib} GiB). Use `limit` o lgb.Sequence.")
    out = np.empty((len(seq), len(contract.model_features)), dtype=np.float32)
    for s in range(0, len(seq), seq.batch_size):
        out[s:s + seq.batch_size] = seq[s:s + seq.batch_size]
    return out

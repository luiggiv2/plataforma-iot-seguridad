"""
Cuotas por (dataset, grupo, clase L1, familia L2, clase fina).

Entrada: la capacidad de cada celda en vectores únicos (de `cache_v4/uniq`), leída de
TODOS los archivos de la partición. No hay orden de lectura ni corte al llegar a una
cuota: la cuota se reparte primero y se llena después (defecto 1 de v2).

Reparto jerárquico por «llenado de agua» (partes iguales limitadas por la capacidad;
lo que una celda no puede llenar pasa a sus hermanas):

  presupuesto -> datasets -> benigno / malicioso -> familias -> clases finas -> grupos

El equilibrio benigno/malicioso se impone DENTRO de cada fuente, porque la etiqueta
está confundida con el dataset (CICIoT2023 es 99 % malicioso y CIC-UNSW-NB15 97,5 %
benigno). `max_imbalance_ratio` limita cuánto puede exceder la clase abundante a la
escasa; el resto del equilibrio lo ponen los pesos (`sampling.add_weights`).
"""

from __future__ import annotations

import pandas as pd

CELL_KEYS = ("dataset", "group_id", "l1", "l2_family", "l2_fine")


def waterfill(capacity: dict, budget: int) -> dict:
    """Reparto entero en partes iguales limitado por capacidad. Determinista (orden de clave)."""
    keys = sorted(capacity, key=str)
    alloc = {k: 0 for k in keys}
    remaining = int(min(budget, sum(int(capacity[k]) for k in keys)))
    active = [k for k in keys if capacity[k] > 0]
    while remaining > 0 and active:
        share = remaining // len(active)
        if share == 0:
            for k in active[:remaining]:
                alloc[k] += 1
            break
        nxt = []
        for k in active:
            give = min(share, int(capacity[k]) - alloc[k])
            alloc[k] += give
            remaining -= give
            if alloc[k] < capacity[k]:
                nxt.append(k)
        active = nxt
    return alloc


def _nested(cells: pd.DataFrame, levels: list[str], budget: int) -> pd.Series:
    """Llenado de agua recursivo por niveles. Devuelve la cuota por fila de `cells`."""
    quota = pd.Series(0, index=cells.index, dtype="int64")
    if budget <= 0 or cells.empty:
        return quota
    if not levels:
        alloc = waterfill(dict(zip(cells.index, cells["capacity"])), budget)
        return pd.Series(alloc, dtype="int64").reindex(cells.index).fillna(0).astype("int64")
    lvl = levels[0]
    caps = cells.groupby(lvl)["capacity"].sum().to_dict()
    alloc = waterfill(caps, budget)
    for key, b in alloc.items():
        sub = cells[cells[lvl] == key]
        quota.loc[sub.index] = _nested(sub, levels[1:], b)
    return quota


def allocate(cells: pd.DataFrame, budget: int | None, *, benign_fraction: float = 0.5,
             max_imbalance_ratio: float | None = 4.0, dataset_weights: dict | None = None,
             redistribute_across_datasets: bool = False) -> pd.DataFrame:
    """
    `cells`: columnas CELL_KEYS + `capacity`. Devuelve `cells` con la columna `quota`.
    `budget=None` toma toda la capacidad (sujeta a `max_imbalance_ratio`).
    """
    cells = cells.reset_index(drop=True).copy()
    cells["quota"] = 0
    ds_cap = cells.groupby("dataset")["capacity"].sum().to_dict()
    total = int(sum(ds_cap.values()))
    budget = total if budget is None else int(min(budget, total))
    if redistribute_across_datasets:
        ds_budget = waterfill(ds_cap, budget)
    else:   # parte fija por dataset; lo que no llena un dataset NO pasa a otro
        w = dataset_weights or {d: 1.0 for d in ds_cap}
        s = sum(w[d] for d in ds_cap)
        ds_budget = {d: int(min(ds_cap[d], budget * w[d] / s)) for d in ds_cap}
    for d, b in ds_budget.items():
        sub = cells[cells.dataset == d]
        cap = {k: int(sub.loc[sub.l1 == k, "capacity"].sum()) for k in (0, 1)}
        want = {0: int(round(b * benign_fraction)), 1: b - int(round(b * benign_fraction))}
        got = {k: min(want[k], cap[k]) for k in (0, 1)}
        # El déficit de una clase pasa a la otra, dentro del mismo dataset…
        for k, o in ((0, 1), (1, 0)):
            spare = want[k] - got[k]
            if spare > 0:
                got[o] = min(cap[o], got[o] + spare)
        # …con un tope de desequilibrio.
        if max_imbalance_ratio is not None and min(got.values()) > 0:
            lo = min(got, key=got.get)
            hi = 1 - lo
            got[hi] = min(got[hi], int(max_imbalance_ratio * got[lo]))
        cells.loc[sub.index[sub.l1 == 0], "quota"] = _nested(sub[sub.l1 == 0], ["group_id"], got[0])
        cells.loc[sub.index[sub.l1 == 1], "quota"] = _nested(
            sub[sub.l1 == 1], ["l2_family", "l2_fine", "group_id"], got[1])
    if (cells.quota > cells.capacity).any():
        raise AssertionError("cuota mayor que la capacidad")
    return cells


def summarize(cells: pd.DataFrame) -> dict:
    by = cells.groupby(["dataset", "l1", "l2_family"]).agg(
        capacity=("capacity", "sum"), quota=("quota", "sum"), n_groups=("group_id", "nunique"),
        n_groups_sampled=("quota", lambda q: int((q > 0).sum()))).reset_index()
    return {"total_quota": int(cells.quota.sum()), "total_capacity": int(cells.capacity.sum()),
            "cells": int(len(cells)), "cells_with_quota": int((cells.quota > 0).sum()),
            "cells_not_full": int(((cells.quota < cells.capacity)).sum()),
            "by_dataset_class": by.to_dict("records")}

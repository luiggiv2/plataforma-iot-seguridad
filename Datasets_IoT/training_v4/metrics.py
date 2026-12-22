"""
Métricas por dataset y agregadas, con intervalos bootstrap por grupo.

* Cada métrica se da por dataset, agrupada («pooled») y en domain-macro (media simple
  entre datasets: cada fuente pesa lo mismo, tenga las filas que tenga).
* L1: F1-macro, MCC, PR-AUC, ROC-AUC, pAUC al 1 % de FPR, FPR, FNR y ECE.
* L2: F1-macro y F1, precisión y recall por clase.
* Bootstrap por GRUPO dentro de cada dataset (los flujos de un grupo no son
  independientes): se remuestrean grupos con reemplazo y se recalcula todo.
* `weight`: si se pasa (p. ej. `n_rows`), cada vector cuenta tantas veces como filas
  representa; sin él, cada vector distinto cuenta una vez.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score


def _div(a, b):
    a, b = np.asarray(a, dtype=np.float64), np.asarray(b, dtype=np.float64)
    return np.divide(a, b, out=np.zeros(np.broadcast(a, b).shape), where=b > 0)


def binary_counts(y, pred, w=None) -> np.ndarray:
    """[tp, fp, tn, fn] con la clase positiva = malicioso (1)."""
    y, pred = np.asarray(y).astype(bool), np.asarray(pred).astype(bool)
    w = np.ones(len(y)) if w is None else np.asarray(w, dtype=np.float64)
    return np.array([w[y & pred].sum(), w[~y & pred].sum(), w[~y & ~pred].sum(), w[y & ~pred].sum()])


def binary_from_counts(c) -> dict:
    """Métricas a partir de conteos [..., 4]; admite lotes (bootstrap)."""
    c = np.asarray(c, dtype=np.float64)
    tp, fp, tn, fn = c[..., 0], c[..., 1], c[..., 2], c[..., 3]
    f1_pos = _div(2 * tp, 2 * tp + fp + fn)
    f1_neg = _div(2 * tn, 2 * tn + fn + fp)
    mcc = _div(tp * tn - fp * fn, np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)))
    return {"f1_macro": (f1_pos + f1_neg) / 2, "f1_malicious": f1_pos, "f1_benign": f1_neg, "mcc": mcc,
            "fpr": _div(fp, fp + tn), "fnr": _div(fn, fn + tp), "accuracy": _div(tp + tn, tp + tn + fp + fn),
            "precision": _div(tp, tp + fp), "recall": _div(tp, tp + fn)}


def ece(y, p, w=None, bins: int = 15) -> float:
    y, p = np.asarray(y, dtype=np.float64), np.asarray(p, dtype=np.float64)
    w = np.ones(len(y)) if w is None else np.asarray(w, dtype=np.float64)
    idx = np.minimum((p * bins).astype(int), bins - 1)
    tot = w.sum()
    out = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            wb = w[m].sum()
            out += wb / tot * abs(np.average(y[m], weights=w[m]) - np.average(p[m], weights=w[m]))
    return float(out)


def _scalar(d: dict) -> dict:
    return {k: float(v) for k, v in d.items()}


def _rank_metrics(y, s, w=None) -> dict:
    y = np.asarray(y)
    if len(np.unique(y)) < 2:
        return {"pr_auc": None, "roc_auc": None, "pauc_fpr01": None}
    return {"pr_auc": float(average_precision_score(y, s, sample_weight=w)),
            "roc_auc": float(roc_auc_score(y, s, sample_weight=w)),
            "pauc_fpr01": float(roc_auc_score(y, s, sample_weight=w, max_fpr=0.01))}


def _boot_idx(n_groups: int, n_boot: int, rng) -> np.ndarray:
    return rng.integers(0, n_groups, size=(n_boot, n_groups))


def _ci(a) -> list:
    return [float(np.percentile(a, 2.5)), float(np.percentile(a, 97.5))]


L1_BOOT_KEYS = ("f1_macro", "mcc", "fpr", "fnr")


def l1_report(df: pd.DataFrame, *, score: str = "score", pred: str = "pred", weight: str | None = None,
              n_boot: int = 300, seed: int = 0) -> dict:
    """`df`: dataset, group_id, y (0/1), `score` (probabilidad de malicioso), `pred` (0/1)."""
    rng = np.random.default_rng(seed)
    out: dict = {"by_dataset": {}, "weight": weight or "vector único"}
    boots = {}
    for d, sub in df.groupby("dataset", sort=True):
        w = None if weight is None else sub[weight].to_numpy()
        m = _scalar(binary_from_counts(binary_counts(sub["y"], sub[pred], w)))
        m.update(_rank_metrics(sub["y"].to_numpy(), sub[score].to_numpy(), w))
        m["ece"] = ece(sub["y"], sub[score], w)
        m.update({"n": int(len(sub)), "n_benign": int((sub["y"] == 0).sum()), "n_malicious": int((sub["y"] == 1).sum()),
                  "n_groups": int(sub["group_id"].nunique())})
        codes, _ = pd.factorize(sub["group_id"])
        G = codes.max() + 1
        y, p = sub["y"].to_numpy().astype(bool), sub[pred].to_numpy().astype(bool)
        ww = np.ones(len(sub)) if w is None else w
        C = np.stack([np.bincount(codes, weights=ww * m_, minlength=G)
                      for m_ in (y & p, ~y & p, ~y & ~p, y & ~p)], axis=1)
        if n_boot and G >= 2:
            b = binary_from_counts(C[_boot_idx(G, n_boot, rng)].sum(axis=1))
            boots[d] = b
            m["ci95"] = {k: _ci(b[k]) for k in L1_BOOT_KEYS}
        out["by_dataset"][d] = m
    w = None if weight is None else df[weight].to_numpy()
    pooled = _scalar(binary_from_counts(binary_counts(df["y"], df[pred], w)))
    pooled.update(_rank_metrics(df["y"].to_numpy(), df[score].to_numpy(), w))
    pooled["n"] = int(len(df))
    out["pooled"] = pooled
    keys = ("f1_macro", "mcc", "fpr", "fnr", "pr_auc", "roc_auc", "pauc_fpr01", "ece")
    dm = {k: float(np.mean([v[k] for v in out["by_dataset"].values() if v.get(k) is not None]))
          for k in keys}
    if boots and len(boots) == len(out["by_dataset"]):
        dm["ci95"] = {k: _ci(np.mean([boots[d][k] for d in boots], axis=0)) for k in L1_BOOT_KEYS}
    worst = min(out["by_dataset"], key=lambda d: out["by_dataset"][d]["f1_macro"])
    dm["worst_dataset"] = worst
    dm["worst_dataset_f1_macro"] = out["by_dataset"][worst]["f1_macro"]
    out["domain_macro"] = dm
    return out


def confusion(y, pred, k: int, w=None) -> np.ndarray:
    w = np.ones(len(y)) if w is None else np.asarray(w, dtype=np.float64)
    return np.bincount(np.asarray(y) * k + np.asarray(pred), weights=w, minlength=k * k).reshape(k, k)


def multiclass_from_confusion(C) -> dict:
    """C[..., verdadera, predicha]. F1-macro sobre las clases con soporte."""
    C = np.asarray(C, dtype=np.float64)
    tp = np.diagonal(C, axis1=-2, axis2=-1)
    support, predicted = C.sum(axis=-1), C.sum(axis=-2)
    prec, rec = _div(tp, predicted), _div(tp, support)
    f1 = _div(2 * tp, support + predicted)
    has = support > 0
    return {"f1": f1, "precision": prec, "recall": rec, "support": support,
            "f1_macro": _div((f1 * has).sum(axis=-1), has.sum(axis=-1)),
            "accuracy": _div(tp.sum(axis=-1), support.sum(axis=-1))}


def l2_report(df: pd.DataFrame, classes: list[str], *, pred: str = "pred", weight: str | None = None,
              subset: list[str] | None = None, n_boot: int = 300, seed: int = 0) -> dict:
    """
    `df`: dataset, group_id, y (índice de clase), `pred` (índice). `subset`: clases sobre las
    que además se calcula un F1-macro restringido (p. ej. solo familias con dos fuentes o más).
    """
    rng = np.random.default_rng(seed)
    k = len(classes)
    sub_idx = None if subset is None else np.array([classes.index(c) for c in subset if c in classes])

    def pack(C):
        m = multiclass_from_confusion(C)
        r = {"f1_macro": float(m["f1_macro"]), "accuracy": float(m["accuracy"]), "n": int(C.sum()),
             "per_class": {classes[i]: {"f1": float(m["f1"][i]), "precision": float(m["precision"][i]),
                                        "recall": float(m["recall"][i]), "support": float(m["support"][i])}
                           for i in range(k) if m["support"][i] > 0}}
        if sub_idx is not None and len(sub_idx):
            has = m["support"][sub_idx] > 0
            r["f1_macro_subset"] = float(m["f1"][sub_idx][has].mean()) if has.any() else None
        return r

    out: dict = {"classes": classes, "by_dataset": {}, "weight": weight or "vector único"}
    boots = {}
    for d, s in df.groupby("dataset", sort=True):
        w = None if weight is None else s[weight].to_numpy()
        C = confusion(s["y"].to_numpy(), s[pred].to_numpy(), k, w)
        r = pack(C)
        r["n_groups"] = int(s["group_id"].nunique())
        codes, _ = pd.factorize(s["group_id"])
        G = codes.max() + 1
        if n_boot and G >= 2:
            ww = np.ones(len(s)) if w is None else w
            flat = codes * k * k + s["y"].to_numpy() * k + s[pred].to_numpy()
            Cg = np.bincount(flat, weights=ww, minlength=G * k * k).reshape(G, k, k)
            b = multiclass_from_confusion(Cg[_boot_idx(G, n_boot, rng)].sum(axis=1))["f1_macro"]
            boots[d] = b
            r["ci95"] = {"f1_macro": _ci(b)}
        out["by_dataset"][d] = r
    w = None if weight is None else df[weight].to_numpy()
    out["pooled"] = pack(confusion(df["y"].to_numpy(), df[pred].to_numpy(), k, w))
    dm = {"f1_macro": float(np.mean([v["f1_macro"] for v in out["by_dataset"].values()]))}
    if boots and len(boots) == len(out["by_dataset"]):
        dm["ci95"] = {"f1_macro": _ci(np.mean([boots[d] for d in boots], axis=0))}
    worst = min(out["by_dataset"], key=lambda d: out["by_dataset"][d]["f1_macro"])
    dm.update({"worst_dataset": worst, "worst_dataset_f1_macro": out["by_dataset"][worst]["f1_macro"]})
    out["domain_macro"] = dm
    return out

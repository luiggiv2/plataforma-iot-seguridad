"""
Entrenamiento y evaluación en validación.

Modelos
-------
L1  LightGBM binario (principal), sobre `lgb.Sequence`: la matriz float32 de train no se
    materializa. Random Forest con `max_samples` por árbol sobre un prefijo acotado de la
    muestra (la muestra está en orden aleatorio estable). Isolation Forest ajustado SOLO
    con benigno de train, como señal informativa.
L2  LightGBM multiclase por familia y por nivel fino; Random Forest por familia.
    NO hay Isolation Forest en L2: L2 solo ve tráfico malicioso y no existe una clase
    «normal» con la que ajustarlo (en v2 se tomó la clase de ataque más frecuente y sus
    métricas no significaban nada). Lo sustituye un umbral de rechazo sobre la
    probabilidad máxima calibrada («ataque de familia desconocida»).

Sin SMOTE y sin Optuna. El desbalance se trata con cuotas y pesos (`w_l1`, `w_l2`).

Uso de las particiones
----------------------
train       ajuste de modelos y del imputador, Y elección del número de árboles de LightGBM
            (validación cruzada por grupos dentro de train, ver `select_rounds_group_cv`).
validation  calibración isotónica, umbrales y métricas. NO decide el número de árboles.
test        sellado; este módulo no lo abre.

Calibración y umbrales se eligen con validación, así que medirlos sobre la misma
validación sería optimista. Las métricas «oof» usan ajuste cruzado en 2 mitades de
validación partidas POR GRUPO: se calibra y se eligen umbrales en una mitad y se mide
en la otra. Los calibradores y umbrales que se guardan se ajustan con toda la validación.
No hay early stopping sobre validación: sus pocos grupos (6 en IoT-23) son de otras capturas
y la pérdida subía casi desde el primer árbol (13, 13, 1 y 43 árboles en la curva de escala).
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression

from . import PIPELINE_VERSION, guard, lgbdata, manifest, metrics, preprocess, schema, taxonomy

META_COLS = ["dataset", "group_id", "l1", "l2_family", "l2_fine", "n_rows", "w_base", "w_l1", "w_l2"]


# ── Utilidades ───────────────────────────────────────────────────────────────

def group_folds(meta: pd.DataFrame, seed: int) -> np.ndarray:
    """Mitad 0/1 por grupo, alternando dentro de cada dataset en orden de hash (determinista)."""
    fold = {}
    for d, sub in meta.groupby("dataset"):
        gs = sorted(sub["group_id"].unique(), key=lambda g: hashlib.sha256(f"{seed}:{g}".encode()).hexdigest())
        for i, g in enumerate(gs):
            fold[g] = i % 2
    return meta["group_id"].map(fold).to_numpy()


STOPPING_DEFAULTS = {
    "method": "group_cv",        # "group_cv" | "fixed" (usa num_boost_round tal cual)
    "folds": 3,                  # pliegues por grupo, repartidos dentro de cada dataset
    "min_iterations": 100,       # suelo del número de árboles
    "eval_every": 10,            # cada cuántas iteraciones se mide la métrica en los pliegues
    "max_rows": 2_000_000,       # tope de filas de train para la CV (submuestra estratificada)
    "min_rows_per_stratum": 5000,
    "metric": None,              # None -> domain_macro_pr_auc (binario) / domain_macro_f1 (multiclase)
    "min_delta": 0.0,
    # "patience": por defecto, `early_stopping_rounds` del bloque del modelo
}
BINARY_STOP_METRICS = ("domain_macro_pr_auc", "domain_macro_f1", "domain_macro_logloss")
MULTI_STOP_METRICS = ("domain_macro_f1", "domain_macro_logloss")


def stopping_settings(cfg_stop: dict | None, params: dict, num_class: int | None) -> dict:
    """Mezcla: valores por defecto < bloque global `lgb_stopping` < `stopping` del bloque del modelo."""
    st = {**STOPPING_DEFAULTS, **(cfg_stop or {}), **(params.get("stopping") or {})}
    unknown = set(st) - set(STOPPING_DEFAULTS) - {"patience"}
    if unknown:
        raise ValueError(f"lgb_stopping: claves desconocidas {sorted(unknown)}")
    if st["method"] not in ("group_cv", "fixed"):
        raise ValueError(f"lgb_stopping.method desconocido: {st['method']!r}")
    allowed = MULTI_STOP_METRICS if num_class else BINARY_STOP_METRICS
    st["metric"] = st["metric"] or allowed[0]
    if st["metric"] not in allowed:
        raise ValueError(f"lgb_stopping.metric {st['metric']!r} no vale aquí; opciones: {allowed}")
    st["patience"] = int(st.get("patience", params.get("early_stopping_rounds", 50)))
    if int(st["folds"]) < 2:
        raise ValueError("lgb_stopping.folds debe ser >= 2")
    return st


def cv_subsample(dataset: np.ndarray, y: np.ndarray, max_rows: int, min_per_stratum: int) -> np.ndarray:
    """Filas (crecientes) de una submuestra estratificada por dataset × etiqueta.

    La muestra ya está en orden aleatorio estable, así que «las primeras k de cada estrato»
    es un muestreo aleatorio determinista. Los estratos pequeños conservan un mínimo.
    """
    n = len(y)
    if n <= max_rows:
        return np.arange(n, dtype=np.int64)
    df = pd.DataFrame({"d": dataset, "y": y})
    rank = df.groupby(["d", "y"], sort=False).cumcount().to_numpy()
    size = df.groupby(["d", "y"], sort=False)["y"].transform("size").to_numpy()
    quota = np.maximum(np.ceil(size * (max_rows / n)), np.minimum(size, min_per_stratum))
    return np.flatnonzero(rank < quota).astype(np.int64)


def group_kfold(dataset: np.ndarray, groups: np.ndarray, y: np.ndarray, k: int, seed: int) -> np.ndarray:
    """Pliegue 0..k-1 por fila; un grupo entero cae en un solo pliegue.

    Se reparte DENTRO de cada dataset (todo dataset con >= k grupos está en todos los pliegues)
    y de forma voraz para equilibrar la masa de cada clase: los grupos van de mayor a menor al
    pliegue donde menos carga hay de sus clases. Determinista (desempate por hash).
    """
    df = pd.DataFrame({"d": dataset, "g": groups, "y": y})
    fold: dict = {}
    for d, sub in df.groupby("d", sort=True):
        tab = pd.crosstab(sub["g"], sub["y"]).astype(np.float64)
        tab = tab / tab.sum(axis=0)
        order = sorted(tab.index, key=lambda g: (-tab.loc[g].sum(), hashlib.sha256(f"{seed}:{g}".encode()).hexdigest()))
        load = np.zeros((k, tab.shape[1]))
        for g in order:
            v = tab.loc[g].to_numpy()
            f = int(np.argmin(((load + v[None, :]) ** 2).sum(axis=1) - (load ** 2).sum(axis=1)))
            load[f] += v
            fold[(d, g)] = f
    return np.fromiter((fold[k_] for k_ in zip(df["d"], df["g"])), dtype=np.int8, count=len(df))


def _stop_metrics(p: np.ndarray, y: np.ndarray, w: np.ndarray, ds_idx: dict, num_class: int | None) -> dict:
    """Métricas de parada en un pliegue: por dataset y su media simple (domain-macro). Mayor es mejor."""
    from sklearn.metrics import average_precision_score
    per: dict = {}
    eps = 1e-7
    for d, i in ds_idx.items():
        yi, pi, wi = y[i], p[i], w[i]
        m: dict = {}
        if num_class:
            pred = np.argmax(pi, axis=1)
            cm = np.bincount(yi * num_class + pred, minlength=num_class * num_class).reshape(num_class, num_class)
            sup = cm.sum(axis=1)
            f1 = metrics._div(2 * np.diag(cm), sup + cm.sum(axis=0))
            m["domain_macro_f1"] = float(f1[sup > 0].mean())
            pt = np.clip(pi[np.arange(len(yi)), yi], eps, 1.0)
            m["domain_macro_logloss"] = float(np.average(np.log(pt), weights=wi)) if wi.sum() > 0 else np.nan
        else:
            pc = np.clip(pi, eps, 1 - eps)
            m["domain_macro_logloss"] = (float(np.average(np.where(yi == 1, np.log(pc), np.log(1 - pc)), weights=wi))
                                         if wi.sum() > 0 else np.nan)
            pos, neg = np.sort(pi[yi == 1]), np.sort(pi[yi == 0])
            if len(pos) and len(neg):
                m["domain_macro_pr_auc"] = float(average_precision_score(yi, pi))
                tp = len(pos) - np.searchsorted(pos, THRESHOLD_GRID, side="left")
                fp = len(neg) - np.searchsorted(neg, THRESHOLD_GRID, side="left")
                c = np.stack([tp, fp, len(neg) - fp, len(pos) - tp], axis=1)
                m["_f1_grid"] = metrics.binary_from_counts(c)["f1_macro"]
        per[d] = m
    names = MULTI_STOP_METRICS if num_class else BINARY_STOP_METRICS
    out = {}
    for k in names:
        if k == "domain_macro_f1" and not num_class:      # mismo umbral para todos los datasets, como choose_l1_threshold
            grids = [m["_f1_grid"] for m in per.values() if "_f1_grid" in m]
            out[k] = float(np.max(np.mean(grids, axis=0))) if grids else np.nan
            continue
        vals = [m[k] for m in per.values() if k in m and not np.isnan(m[k])]
        out[k] = float(np.mean(vals)) if vals else np.nan
    key = "domain_macro_f1" if num_class else "domain_macro_pr_auc"
    out["_by_dataset"] = {d: m.get(key, np.nan) for d, m in per.items()}
    out["_by_dataset_metric"] = key
    return out


def select_rounds_group_cv(train_seq, y, w, dataset, groups, p: dict, contract: schema.Contract, st: dict, *,
                           max_rounds: int, seed: int, num_class: int | None = None, log=print) -> dict:
    """Número de árboles por validación cruzada POR GRUPO dentro de train (no mira validación).

    Los k modelos avanzan a la vez; cada `eval_every` iteraciones se mide la métrica en el
    pliegue apartado de cada uno y se promedia. Se para cuando la media lleva `patience`
    iteraciones sin mejorar (nunca antes de `min_iterations`). Se elige la iteración de la
    mejor media, con suelo `min_iterations`.
    """
    k, every = int(st["folds"]), max(1, int(st["eval_every"]))
    min_it, patience = min(int(st["min_iterations"]), max_rounds), int(st["patience"])
    t0 = time.time()
    rows = cv_subsample(dataset, y, int(st["max_rows"]), int(st["min_rows_per_stratum"]))
    ds, gr, yy, ww = dataset[rows], groups[rows], np.asarray(y)[rows], np.asarray(w, dtype=np.float64)[rows]
    fold = group_kfold(ds, gr, yy, k, seed)
    X = np.empty((len(rows), len(contract.model_features)), dtype=np.float32)
    bs = train_seq.batch_size
    for s in range(0, len(rows), bs):
        X[s:s + bs] = train_seq[rows[s:s + bs]]
    names = lgbdata.lgb_feature_names(contract)
    cat = [contract.model_features.index(c) for c in contract.categorical]
    pp = {**p, "metric": "None"}
    full = lgb.Dataset(X, label=yy, weight=ww, feature_name=names, categorical_feature=cat, params=dict(pp),
                       free_raw_data=True)
    full.construct()
    del X
    boosters, state, fold_doc = [], [], []
    for f in range(k):
        ho, fit = np.flatnonzero(fold == f), np.flatnonzero(fold != f)
        fold_doc.append({"fold": f, "n_fit": int(len(fit)), "n_holdout": int(len(ho)),
                         "holdout_groups": {d: int(pd.Series(gr[ho][ds[ho] == d]).nunique()) for d in sorted(set(ds[ho]))}})
        if len(ho) == 0 or len(fit) == 0 or len(np.unique(yy[fit])) < 2:
            continue
        dfit = full.subset(fit.tolist(), params=dict(pp))
        dholdout = full.subset(ho.tolist(), params=dict(pp))
        bst = lgb.Booster(params=dict(pp), train_set=dfit)
        bst.add_valid(dholdout, "cv_holdout")
        ds_idx = {d: np.flatnonzero(ds[ho] == d) for d in sorted(set(ds[ho]))}
        cell: dict = {}

        def feval(preds, _data, y_h=yy[ho].astype(np.int64), w_h=ww[ho], ds_idx=ds_idx, cell=cell):
            if num_class and preds.ndim == 1:
                preds = preds.reshape(num_class, -1).T
            cell["m"] = _stop_metrics(preds, y_h, w_h, ds_idx, num_class)
            return "stop_metric", cell["m"][st["metric"]], True
        boosters.append(bst)
        state.append((feval, cell))
    if len(boosters) < 2:
        log("  cv por grupos: menos de 2 pliegues utilizables; se usa min_iterations")
        return {"method": "group_cv", "selected_rounds": min_it, "fallback": "pliegues insuficientes", "folds": fold_doc}
    metric_names = MULTI_STOP_METRICS if num_class else BINARY_STOP_METRICS
    curve = {"iterations": [], "mean": [], "by_fold": [], "by_dataset_mean": [], "other_metrics_mean": []}
    best, best_it, it, finished = -np.inf, 0, 0, False
    while it < max_rounds and not finished:
        for bst in boosters:
            finished = bst.update() or finished
        it += 1
        if it % every and it != max_rounds and not finished:
            continue
        vals, per = [], []
        for bst, (feval, cell) in zip(boosters, state):
            bst.eval_valid(feval)
            vals.append(cell["m"][st["metric"]])
            per.append(cell["m"])
        mean = float(np.nanmean(vals)) if not np.all(np.isnan(vals)) else np.nan
        curve["iterations"].append(it)
        curve["mean"].append(mean)
        curve["by_fold"].append([float(v) for v in vals])
        dsn = sorted({d for m in per for d in m["_by_dataset"]})
        with np.errstate(all="ignore"):
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                curve["by_dataset_mean"].append({d: float(np.nanmean([m["_by_dataset"].get(d, np.nan) for m in per])) for d in dsn})
                curve["other_metrics_mean"].append({n: float(np.nanmean([m[n] for m in per])) for n in metric_names})
        if not np.isnan(mean) and mean > best + float(st["min_delta"]):
            best, best_it = mean, it
        if it >= min_it and it - best_it >= patience:
            break
    del boosters, full
    selected = int(min(max(best_it, min_it), max_rounds))
    doc = {"method": "group_cv", "metric": st["metric"], "by_dataset_metric": per[0]["_by_dataset_metric"],
           "folds_requested": k, "folds_used": len(state), "min_iterations": min_it, "patience": patience,
           "eval_every": every, "max_rounds": max_rounds, "n_rows_cv": int(len(rows)), "n_rows_train": int(len(y)),
           "n_groups_cv": int(pd.Series(gr).nunique()), "best_cv_iteration": int(best_it),
           "best_cv_score": None if not np.isfinite(best) else float(best), "rounds_run": int(it),
           "hit_max_rounds": bool(it >= max_rounds and it - best_it < patience), "selected_rounds": selected,
           "seconds": round(time.time() - t0, 1), "folds": fold_doc, "curve": curve}
    log(f"  cv por grupos ({len(state)} pliegues, {len(rows):,} filas, {doc['n_groups_cv']} grupos, {st['metric']}): "
        f"mejor media {doc['best_cv_score']} en la iteración {best_it}; se corrieron {it}; "
        f"árboles elegidos {selected}; {doc['seconds']} s")
    return doc


def fit_lgb(train_seq, y, w, dataset, groups, params: dict, contract: schema.Contract, *, stopping: dict | None = None,
            threads: int, seed: int, num_class: int | None = None, log=print) -> tuple[lgb.Booster, dict]:
    """LightGBM con un número FIJO de árboles, elegido dentro de train.

    1. `select_rounds_group_cv` elige el número de árboles con CV por grupos dentro de train.
    2. Se entrena con todo train y ese número, sin early stopping y sin conjunto de evaluación.
    La partición de validación no interviene: queda para calibración, umbrales y métricas.
    """
    p = dict(params)
    st = stopping_settings(stopping, p, num_class)
    p.pop("stopping", None)
    rounds = int(p.pop("num_boost_round"))
    p.pop("early_stopping_rounds", None)
    p.update({"num_threads": threads, "seed": seed, "verbosity": -1, "deterministic": True,
              "force_col_wise": True, "bin_construct_sample_cnt": 200000})
    if num_class:
        p.update({"objective": "multiclass", "num_class": num_class, "metric": "None"})
    else:
        p.update({"objective": "binary", "metric": "None"})
    if st["method"] == "group_cv":
        sel = select_rounds_group_cv(train_seq, y, w, np.asarray(dataset), np.asarray(groups), p, contract, st,
                                     max_rounds=rounds, seed=seed, num_class=num_class, log=log)
    else:
        sel = {"method": "fixed", "selected_rounds": rounds}
    n_rounds = int(sel["selected_rounds"])
    names = lgbdata.lgb_feature_names(contract)
    cat = [contract.model_features.index(c) for c in contract.categorical]
    t0 = time.time()
    dtrain = lgb.Dataset(train_seq, label=y, weight=w, feature_name=names, categorical_feature=cat,
                         params=dict(p), free_raw_data=True)
    dtrain.construct()
    t_ds = time.time() - t0
    t1 = time.time()
    booster = lgb.train(p, dtrain, num_boost_round=n_rounds)
    booster.best_iteration = booster.current_iteration()
    info = {"n_train": int(len(y)), "dataset_seconds": round(t_ds, 1), "train_seconds": round(time.time() - t1, 1),
            "best_iteration": int(booster.current_iteration()), "rounds_run": int(booster.current_iteration()),
            "stopping": sel, "rss_gib_after": round(guard.rss_gib(), 3)}
    log(f"  lgb: n={info['n_train']:,} dataset {info['dataset_seconds']} s, entrenamiento {info['train_seconds']} s, "
        f"árboles {info['best_iteration']} ({sel['method']}), RSS {info['rss_gib_after']} GiB")
    return booster, info


def fit_isotonic(p, y, w) -> IsotonicRegression:
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    iso.fit(np.asarray(p, dtype=np.float64), np.asarray(y, dtype=np.float64), sample_weight=w)
    return iso


THRESHOLD_GRID = np.round(np.arange(0.02, 0.99, 0.01), 2)


def choose_l1_threshold(p, y, dataset) -> float:
    """Umbral que maximiza el F1-macro medio entre datasets (domain-macro)."""
    best_t, best = 0.5, -1.0
    ds = pd.Series(dataset)
    idx = [np.flatnonzero((ds == d).to_numpy()) for d in sorted(ds.unique())]
    for t in THRESHOLD_GRID:
        pred = p >= t
        f = np.mean([metrics.binary_from_counts(metrics.binary_counts(y[i], pred[i]))["f1_macro"] for i in idx])
        if f > best + 1e-12:
            best, best_t = f, float(t)
    return best_t


def crossfit_l1(p, y, w, dataset, folds) -> dict:
    """Calibración isotónica + umbral con ajuste cruzado por grupo. Devuelve OOF y los objetos finales."""
    oof_p = np.zeros(len(p))
    oof_pred = np.zeros(len(p), dtype=np.int8)
    fold_t = {}
    for f in (0, 1):
        fit, app = folds != f, folds == f
        if fit.sum() == 0 or app.sum() == 0 or len(np.unique(y[fit])) < 2:
            oof_p[app], oof_pred[app] = p[app], (p[app] >= 0.5)
            continue
        iso = fit_isotonic(p[fit], y[fit], w[fit])
        t = choose_l1_threshold(iso.predict(p[fit]), y[fit], dataset[fit])
        oof_p[app] = iso.predict(p[app])
        oof_pred[app] = oof_p[app] >= t
        fold_t[f] = t
    iso = fit_isotonic(p, y, w)
    t = choose_l1_threshold(iso.predict(p), y, dataset)
    return {"oof_p": oof_p, "oof_pred": oof_pred, "calibrator": iso, "threshold": t, "fold_thresholds": fold_t}


def calibrate_l2_fit(P, y, w) -> list:
    return [fit_isotonic(P[:, k], (y == k), w) if (y == k).any() else None for k in range(P.shape[1])]


def calibrate_l2_apply(cals: list, P) -> np.ndarray:
    Q = np.column_stack([P[:, k] if c is None else c.predict(P[:, k]) for k, c in enumerate(cals)])
    s = Q.sum(axis=1, keepdims=True)
    return np.where(s > 0, Q / np.where(s > 0, s, 1), 1.0 / Q.shape[1])


def choose_l2_thresholds(Q, y) -> np.ndarray:
    """Un umbral por clase (uno contra el resto) que maximiza el F1 de esa clase."""
    k = Q.shape[1]
    out = np.full(k, 0.5)
    grid = np.round(np.arange(0.05, 0.96, 0.05), 2)
    for c in range(k):
        pos = y == c
        if not pos.any():
            continue
        best = -1.0
        for t in grid:
            pred = Q[:, c] >= t
            tp = (pred & pos).sum()
            f1 = 2 * tp / max(pred.sum() + pos.sum(), 1)
            if f1 > best + 1e-12:
                best, out[c] = f1, t
    return out


def decide_l2(Q, thresholds) -> np.ndarray:
    return np.argmax(Q / thresholds[None, :], axis=1)


def crossfit_l2(P, y, w, folds) -> dict:
    oof = np.argmax(P, axis=1)
    oof_max = P.max(axis=1)
    for f in (0, 1):
        fit, app = folds != f, folds == f
        if fit.sum() == 0 or app.sum() == 0:
            continue
        cals = calibrate_l2_fit(P[fit], y[fit], w[fit])
        th = choose_l2_thresholds(calibrate_l2_apply(cals, P[fit]), y[fit])
        Q = calibrate_l2_apply(cals, P[app])
        oof[app] = decide_l2(Q, th)
        oof_max[app] = Q.max(axis=1)
    cals = calibrate_l2_fit(P, y, w)
    Q = calibrate_l2_apply(cals, P)
    th = choose_l2_thresholds(Q, y)
    return {"oof_pred": oof, "oof_max": oof_max, "calibrators": cals, "thresholds": th}


def fine_labels(meta: pd.DataFrame, support: dict) -> np.ndarray:
    return np.array([taxonomy.fine_label(f, s, support) for f, s in zip(meta["l2_family"], meta["l2_fine"])])


def _json(obj):
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return str(obj)


# ── Corrida ──────────────────────────────────────────────────────────────────

def run(cfg: dict, sample_dir: Path, odir: Path, log=print, l1_only: bool = False,
        train_limit: int | None = None) -> dict:
    contract = schema.get_contract(cfg["contract"])
    threads, seed = int(cfg.get("threads", 6)), int(cfg.get("model_seed", 42))
    train_path, val_path = Path(sample_dir) / "train.parquet", Path(sample_dir) / "validation.parquet"
    mdir = guard.safe_mkdir(Path(odir) / "models")
    t_start = time.time()
    resources: dict = {}
    nb, bseed = int(cfg["bootstrap"]["n"]), int(cfg["bootstrap"]["seed"])

    tr = lgbdata.read_columns(train_path, META_COLS, limit=train_limit)
    va = lgbdata.read_columns(val_path, META_COLS + ["seen_in_train"])
    X_val = lgbdata.load_matrix(val_path, contract, max_gib=2.0)
    folds = group_folds(va, seed)
    log(f"train {len(tr):,} vectores; validation {len(va):,} vectores; RSS {guard.rss_gib():.2f} GiB")

    # ── L1 · LightGBM ────────────────────────────────────────────────────
    y_tr, y_va = tr["l1"].to_numpy().astype(np.int8), va["l1"].to_numpy().astype(np.int8)
    w_va = va["w_l1"].to_numpy().astype(np.float64)
    ds_va = va["dataset"].to_numpy()
    seq = lgbdata.ParquetSequence(train_path, contract, limit=train_limit, batch_size=int(cfg.get("batch_rows", 65536)))
    log("L1 LightGBM")
    l1_lgb, info = fit_lgb(seq, y_tr, tr["w_l1"].to_numpy(), tr["dataset"].to_numpy(), tr["group_id"].to_numpy(),
                           cfg["lgb_l1"], contract, stopping=cfg.get("lgb_stopping"), threads=threads, seed=seed, log=log)
    resources["l1_lgb"] = info
    l1_lgb.save_model(str(guard.assert_writable(mdir / "l1_lgb.txt")), num_iteration=l1_lgb.best_iteration)
    p_lgb = l1_lgb.predict(X_val, num_iteration=l1_lgb.best_iteration, num_threads=threads)
    cf_lgb = crossfit_l1(p_lgb, y_va, w_va, ds_va, folds)

    base = va[["dataset", "group_id", "n_rows", "seen_in_train"]].copy()
    base["y"] = y_va

    def rep(score, pred, weight=None, mask=None, boot=True):
        d = base.assign(score=score, pred=np.asarray(pred).astype(np.int8))
        if mask is not None:
            d = d[mask]
        return metrics.l1_report(d, weight=weight, n_boot=nb if boot else 0, seed=bseed)

    m_l1: dict = {
        "lgb_raw_umbral_0.5": rep(p_lgb, p_lgb >= 0.5),
        "lgb_calibrado_oof": rep(cf_lgb["oof_p"], cf_lgb["oof_pred"]),
        "lgb_calibrado_oof_ponderado_por_filas": rep(cf_lgb["oof_p"], cf_lgb["oof_pred"], weight="n_rows", boot=False),
        "lgb_calibrado_oof_solo_vectores_no_vistos_en_train": rep(
            cf_lgb["oof_p"], cf_lgb["oof_pred"], mask=~va["seen_in_train"].to_numpy(), boot=False),
    }
    calibration = {"l1_lgb": {"ece_antes": metrics.ece(y_va, p_lgb, w_va), "ece_despues_oof": metrics.ece(y_va, cf_lgb["oof_p"], w_va)}}
    thresholds: dict = {"l1": {"lgb": cf_lgb["threshold"], "lgb_folds": cf_lgb["fold_thresholds"],
                               "criterio": "máximo F1-macro medio entre datasets, sobre probabilidad calibrada"}}
    calibrators: dict = {"l1_lgb": cf_lgb["calibrator"]}
    gain = l1_lgb.feature_importance(importance_type="gain", iteration=l1_lgb.best_iteration)
    importance = sorted(zip(contract.model_features, map(float, gain)), key=lambda kv: -kv[1])
    seen_share = va.groupby("dataset")["seen_in_train"].mean().round(4).to_dict()

    result: dict = {"l1": m_l1}
    classes_doc: dict = {"l1": ["Benign", "Malicious"]}
    pre = preprocess.PreprocessorV4(cfg["contract"])

    if not l1_only:
        # ── Matriz acotada de train para RF e IF (prefijo de la muestra, orden aleatorio) ──
        rf_cfg, if_cfg = cfg["rf"], cfg["iforest"]
        n_ram = min(len(tr), int(rf_cfg["max_rows_in_ram"]))
        X_tr = lgbdata.load_matrix(train_path, contract, limit=n_ram, max_gib=2.5)
        pre.fit(X_tr, partition="train")
        pre.transform(X_tr, inplace=True)
        Xv = pre.transform(X_val)
        trr = tr.iloc[:n_ram]
        log(f"RF/IF: {n_ram:,} filas de train en RAM ({X_tr.nbytes / 2**30:.2f} GiB); RSS {guard.rss_gib():.2f} GiB")

        def fit_rf(X, y, w):
            t0 = time.time()
            rf = RandomForestClassifier(
                n_estimators=int(rf_cfg["n_estimators"]), max_samples=min(int(rf_cfg["max_samples"]), len(y)),
                min_samples_leaf=int(rf_cfg["min_samples_leaf"]), max_features=rf_cfg["max_features"],
                max_depth=rf_cfg.get("max_depth"), bootstrap=True, n_jobs=threads, random_state=seed)
            rf.fit(X, y, sample_weight=w)
            return rf, {"n_train": int(len(y)), "train_seconds": round(time.time() - t0, 1),
                        "rss_gib_after": round(guard.rss_gib(), 3)}

        log("L1 Random Forest")
        l1_rf, info = fit_rf(X_tr, trr["l1"].to_numpy(), trr["w_l1"].to_numpy())
        resources["l1_rf"] = info
        joblib.dump(l1_rf, guard.assert_writable(mdir / "l1_rf.joblib"), compress=3)
        p_rf = l1_rf.predict_proba(Xv)[:, list(l1_rf.classes_).index(1)]
        cf_rf = crossfit_l1(p_rf, y_va, w_va, ds_va, folds)
        m_l1["rf_calibrado_oof"] = rep(cf_rf["oof_p"], cf_rf["oof_pred"])
        m_l1["regla_or_lgb_rf_oof"] = rep(np.maximum(cf_lgb["oof_p"], cf_rf["oof_p"]),
                                          (cf_lgb["oof_pred"] == 1) | (cf_rf["oof_pred"] == 1))
        thresholds["l1"]["rf"] = cf_rf["threshold"]
        calibrators["l1_rf"] = cf_rf["calibrator"]
        calibration["l1_rf"] = {"ece_antes": metrics.ece(y_va, p_rf, w_va), "ece_despues_oof": metrics.ece(y_va, cf_rf["oof_p"], w_va)}

        # ── L1 · Isolation Forest: SOLO benigno de train ─────────────────
        log("L1 Isolation Forest (solo benigno)")
        benign_rows = np.flatnonzero(trr["l1"].to_numpy() == 0)[: int(if_cfg["max_rows_in_ram"])]
        y_if = trr["l1"].to_numpy()[benign_rows]
        assert (y_if == 0).all(), "el Isolation Forest de L1 solo puede ver benigno"
        t0 = time.time()
        iforest = IsolationForest(n_estimators=int(if_cfg["n_estimators"]),
                                  max_samples=min(int(if_cfg["max_samples"]), len(benign_rows)),
                                  n_jobs=threads, random_state=seed)
        iforest.fit(X_tr[benign_rows])
        resources["l1_iforest"] = {"n_train_benign": int(len(benign_rows)), "train_seconds": round(time.time() - t0, 1)}
        joblib.dump(iforest, guard.assert_writable(mdir / "l1_iforest.joblib"), compress=3)
        s_if = -iforest.score_samples(Xv)
        s_if = (s_if - s_if.min()) / max(s_if.max() - s_if.min(), 1e-12)
        pred_if = np.zeros(len(s_if), dtype=np.int8)
        q = 1.0 - float(if_cfg["target_fpr"])
        for f in (0, 1):
            fit_b = (folds != f) & (y_va == 0)
            if fit_b.any():
                pred_if[folds == f] = s_if[folds == f] >= np.quantile(s_if[fit_b], q)
        m_l1["iforest_solo_benigno_informativo"] = rep(s_if, pred_if, boot=False)
        thresholds["l1"]["iforest_score_normalizado"] = float(np.quantile(s_if[y_va == 0], q))
        thresholds["l1"]["iforest_fpr_objetivo"] = float(if_cfg["target_fpr"])

        # ── L2 ───────────────────────────────────────────────────────────
        def l2_mask(meta):
            return ((meta["l1"] == 1) & ~meta["l2_family"].isin(taxonomy.SENTINELS)).to_numpy()

        mt, mv = l2_mask(tr), l2_mask(va)
        support = taxonomy.supported_fine_classes(
            tr[mt].groupby(["dataset", "l2_family", "l2_fine"]).size().rename("n").reset_index().to_dict("records"))
        families = [f for f in taxonomy.L2_FAMILIES if f in set(tr.loc[mt, "l2_family"])]
        va2 = va[mv].reset_index(drop=True)
        X_val2, folds2 = X_val[mv], folds[mv]
        base2 = va2[["dataset", "group_id", "n_rows"]].copy()
        rows_tr = np.flatnonzero(mt)
        result["l2_family"], result["l2_fine"] = {}, {}
        levels = {
            "family": (families, tr.loc[mt, "l2_family"].to_numpy(), va2["l2_family"].to_numpy(),
                       tr.loc[mt, "w_l2"].to_numpy(), va2["w_l2"].to_numpy(), support["multi_source_families"]),
        }
        from .sampling import balance_weights
        fine_tr, fine_va = fine_labels(tr[mt], support), fine_labels(va2, support)
        fine_classes = sorted(set(fine_tr))
        levels["fine"] = (fine_classes, fine_tr, fine_va,
                          balance_weights(tr.loc[mt, "w_base"].to_numpy(), fine_tr, tr.loc[mt, "dataset"].to_numpy()),
                          balance_weights(va2["w_base"].to_numpy(), fine_va, va2["dataset"].to_numpy()),
                          [c for c in fine_classes if c in support["supported_fine"]
                           or c.split("/")[0] in support["multi_source_families"]])
        for level, (classes, lab_tr, lab_va, w2_tr, w2_va, subset) in levels.items():
            cidx = {c: i for i, c in enumerate(classes)}
            keep = np.array([c in cidx for c in lab_va])       # clases de validación ausentes en train no se evalúan
            y2_tr = np.array([cidx[c] for c in lab_tr], dtype=np.int32)
            y2_va = np.array([cidx.get(c, 0) for c in lab_va], dtype=np.int32)
            log(f"L2 {level} LightGBM ({len(classes)} clases)")
            seq2 = lgbdata.ParquetSequence(train_path, contract, rows=rows_tr, batch_size=int(cfg.get("batch_rows", 65536)))
            booster, info = fit_lgb(seq2, y2_tr, w2_tr, tr.loc[mt, "dataset"].to_numpy(), tr.loc[mt, "group_id"].to_numpy(),
                                    cfg["lgb_l2"], contract, stopping=cfg.get("lgb_stopping"),
                                    threads=threads, seed=seed, num_class=len(classes), log=log)
            resources[f"l2_{level}_lgb"] = info
            booster.save_model(str(guard.assert_writable(mdir / f"l2_{level}_lgb.txt")), num_iteration=booster.best_iteration)
            P = booster.predict(X_val2, num_iteration=booster.best_iteration, num_threads=threads)
            cf2 = crossfit_l2(P[keep], y2_va[keep], w2_va[keep], folds2[keep])
            b2 = base2[keep].assign(y=y2_va[keep])

            def rep2(pred, weight=None, boot=True, b2=b2, classes=classes, subset=subset):
                return metrics.l2_report(b2.assign(pred=pred), classes, weight=weight, subset=subset,
                                         n_boot=nb if boot else 0, seed=bseed)
            out = {
                "lgb_argmax": rep2(np.argmax(P[keep], axis=1)),
                "lgb_calibrado_umbrales_oof": rep2(cf2["oof_pred"]),
                "lgb_calibrado_umbrales_oof_ponderado_por_filas": rep2(cf2["oof_pred"], weight="n_rows", boot=False),
                "subset_multi_fuente": subset,
                "n_validation_sin_clase_en_train": int((~keep).sum()),
            }
            # Rechazo: probabilidad máxima calibrada por debajo del percentil 5 de validación
            tau = float(np.quantile(cf2["oof_max"], 0.05))
            acc = cf2["oof_pred"] == y2_va[keep]
            rej = cf2["oof_max"] < tau
            out["rechazo_prob_maxima"] = {"umbral": tau, "fraccion_rechazada": float(rej.mean()),
                                          "exactitud_aceptados": float(acc[~rej].mean()) if (~rej).any() else None,
                                          "exactitud_rechazados": float(acc[rej].mean()) if rej.any() else None}
            thresholds[f"l2_{level}"] = {"por_clase": dict(zip(classes, map(float, cf2["thresholds"]))),
                                         "regla": "argmax de p_calibrada / umbral", "rechazo_prob_maxima": tau}
            calibrators[f"l2_{level}_lgb"] = cf2["calibrators"]
            classes_doc[f"l2_{level}"] = classes
            if level == "family":
                log("L2 family Random Forest")
                sel = rows_tr[rows_tr < n_ram]
                l2_rf, info = fit_rf(X_tr[sel], y2_tr[: len(sel)], w2_tr[: len(sel)])
                resources["l2_family_rf"] = info
                joblib.dump(l2_rf, guard.assert_writable(mdir / "l2_family_rf.joblib"), compress=3)
                Prf = np.zeros((int(keep.sum()), len(classes)))
                Prf[:, l2_rf.classes_.astype(int)] = l2_rf.predict_proba(Xv[mv][keep])
                out["rf_argmax"] = rep2(np.argmax(Prf, axis=1))
            result[f"l2_{level}"] = out
        result["taxonomy_support_en_train"] = support
        del X_tr
    else:
        pre.medians_ = None

    # ── Artefactos ───────────────────────────────────────────────────────
    odir = Path(odir)
    if pre.medians_ is not None:
        pre.save(mdir)
    joblib.dump(calibrators, guard.assert_writable(mdir / "calibrators.joblib"), compress=3)
    guard.safe_write_text(odir / "contract.json", json.dumps(
        {**contract.document(), "contract_sha256": contract.sha256(), "pipeline_version": PIPELINE_VERSION},
        indent=1, ensure_ascii=False))
    guard.safe_write_text(odir / "feature_list.json", json.dumps(
        {"model_schema": contract.model_schema, "contract": contract.name, "n_features": len(contract.model_features),
         "final_features": list(contract.model_features), "lgb_feature_names": lgbdata.lgb_feature_names(contract),
         "categorical_features": list(contract.categorical)}, indent=1, ensure_ascii=False))
    guard.safe_write_text(odir / "thresholds.json", json.dumps(thresholds, indent=1, ensure_ascii=False, default=_json))
    guard.safe_write_text(odir / "classes.json", json.dumps(classes_doc, indent=1, ensure_ascii=False))
    guard.safe_write_text(odir / "taxonomy.json", json.dumps(
        {"families": list(taxonomy.L2_FAMILIES), "sentinels": list(taxonomy.SENTINELS),
         "map": {k: list(v) for k, v in taxonomy.TAXONOMY.items()}, "doubtful": taxonomy.DOUBTFUL,
         "support_in_train": result.get("taxonomy_support_en_train")}, indent=1, ensure_ascii=False))
    guard.safe_write_text(odir / "feature_importance_l1_lgb.json", json.dumps(importance, indent=1, ensure_ascii=False))
    resources["total_seconds"] = round(time.time() - t_start, 1)
    resources["rss_peak_gib"] = round(guard.peak_rss_gib(), 3)
    doc = {
        "run_id": cfg["run_id"], "partition": "validation", "test_sellado": "no leído",
        "protocolo": ("Métricas 'oof': calibración isotónica y umbrales ajustados en una mitad de validación "
                      "(partida por grupo) y medidos en la otra. El número de árboles de LightGBM se elige con "
                      "validación cruzada por grupos dentro de train (resources.*.stopping); validación no interviene. "
                      "L2 se evalúa sobre los maliciosos verdaderos con familia (L1 oráculo)."),
        "sources": cfg["sources"], "n_train": int(len(tr)), "n_validation": int(len(va)),
        "validation_seen_in_train_share": seen_share, "calibration": calibration,
        "lgb_trees": {k: {"selected_rounds": v["best_iteration"], "method": v["stopping"]["method"],
                          "metric": v["stopping"].get("metric"), "best_cv_iteration": v["stopping"].get("best_cv_iteration"),
                          "best_cv_score": v["stopping"].get("best_cv_score")}
                      for k, v in resources.items() if isinstance(v, dict) and "stopping" in v},
        **result,
        "resources": resources,
    }
    guard.safe_write_text(odir / "metrics_validation.json", json.dumps(doc, indent=1, ensure_ascii=False, default=_json))
    guard.safe_write_text(odir / "resources.json", json.dumps(resources, indent=1, ensure_ascii=False, default=_json))
    man = manifest.write(odir, {"run_id": cfg["run_id"], "contract": contract.name, "contract_sha256": contract.sha256()})
    dm = m_l1["lgb_calibrado_oof"]["domain_macro"]
    log(f"L1 LightGBM calibrado (oof, validación): domain-macro F1 {dm['f1_macro']:.4f}, MCC {dm['mcc']:.4f}, "
        f"FPR {dm['fpr']:.4f}, FNR {dm['fnr']:.4f}; manifiesto {man['aggregate_sha256'][:16]}…; "
        f"{resources['total_seconds']} s, RSS pico {resources['rss_peak_gib']} GiB")
    return doc

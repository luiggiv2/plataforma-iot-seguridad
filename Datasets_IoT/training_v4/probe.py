"""
Sonda de procedencia: ¿cuánto se puede adivinar el dataset de origen a partir de las
características?

Un clasificador (LightGBM, rondas fijas, sin ajuste) se entrena con la muestra de train
para predecir el DATASET y se mide en validación (grupos disjuntos). Si acierta casi
siempre, el espacio de características lleva la procedencia escrita, y como la etiqueta
está confundida con el dataset, un detector puede aprender «de qué dataset vienes» en
lugar de «qué haces».

Se mide por separado en benigno y en malicioso (dentro de una misma clase L1 la sonda no
puede apoyarse en la diferencia benigno/ataque), y con CIC-UNSW-NB15 y sin él (su
extractor es Java). El azar es 1/k en exactitud equilibrada.

Es un diagnóstico: no elige nada del modelo y no lee el test.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import balanced_accuracy_score, confusion_matrix, f1_score

from . import guard, lgbdata, schema, sources
from .sampling import balance_weights


def _one(X_tr, d_tr, X_va, d_va, names, cat, rounds, threads, seed) -> dict:
    classes = sorted(set(d_tr) & set(d_va))
    if len(classes) < 2:
        return {"skipped": "menos de dos datasets con datos en train y validación"}
    idx = {c: i for i, c in enumerate(classes)}
    mt, mv = np.isin(d_tr, classes), np.isin(d_va, classes)
    y_tr = np.array([idx[c] for c in d_tr[mt]])
    y_va = np.array([idx[c] for c in d_va[mv]])
    w = balance_weights(np.ones(len(y_tr)), d_tr[mt])
    params = {"objective": "multiclass", "num_class": len(classes), "learning_rate": 0.1, "num_leaves": 63,
              "min_data_in_leaf": 50, "feature_fraction": 0.8, "num_threads": threads, "seed": seed,
              "verbosity": -1, "deterministic": True, "force_col_wise": True}
    ds = lgb.Dataset(X_tr[mt], label=y_tr, weight=w, feature_name=names, categorical_feature=cat)
    booster = lgb.train(params, ds, num_boost_round=rounds)
    pred = np.argmax(booster.predict(X_va[mv], num_threads=threads), axis=1)
    gain = booster.feature_importance(importance_type="gain")
    top = sorted(zip(names, gain / max(gain.sum(), 1e-12)), key=lambda kv: -kv[1])[:10]
    return {"classes": classes, "n_train": int(len(y_tr)), "n_validation": int(len(y_va)),
            "chance_balanced_accuracy": 1.0 / len(classes),
            "balanced_accuracy": float(balanced_accuracy_score(y_va, pred)),
            "accuracy": float((pred == y_va).mean()),
            "f1_macro": float(f1_score(y_va, pred, average="macro")),
            "confusion_rows_true_cols_pred": confusion_matrix(y_va, pred, labels=list(range(len(classes)))).tolist(),
            "top_features_gain_share": [[k, round(float(v), 4)] for k, v in top]}


def run(cfg: dict, sample_dir: Path, odir: Path, log=print) -> dict:
    contract = schema.get_contract(cfg["contract"])
    pc = cfg.get("probe", {})
    n = int(pc.get("max_rows", 1_000_000))
    t0 = time.time()
    tr = lgbdata.read_columns(Path(sample_dir) / "train.parquet", ["dataset", "l1"], limit=n)
    va = lgbdata.read_columns(Path(sample_dir) / "validation.parquet", ["dataset", "l1"])
    X_tr = lgbdata.load_matrix(Path(sample_dir) / "train.parquet", contract, limit=n, max_gib=2.0)
    X_va = lgbdata.load_matrix(Path(sample_dir) / "validation.parquet", contract, max_gib=2.0)
    names = lgbdata.lgb_feature_names(contract)
    disp = dict(zip(names, contract.model_features))
    cat = [contract.model_features.index(c) for c in contract.categorical]
    d_tr, d_va = tr["dataset"].to_numpy(), va["dataset"].to_numpy()
    out: dict = {"run_id": cfg["run_id"], "partition_eval": "validation", "rounds": int(pc.get("num_boost_round", 300)),
                 "scenarios": {}}
    scen = {"todas_las_fuentes": list(cfg["sources"])}
    if sources.UNSW in cfg["sources"] and len(cfg["sources"]) > 2:
        scen["sin_CIC-UNSW-NB15"] = [s for s in cfg["sources"] if s != sources.UNSW]
    for sname, ds in scen.items():
        out["scenarios"][sname] = {}
        for subset, lab in (("todo", None), ("solo_benigno", 0), ("solo_malicioso", 1)):
            mt = np.isin(d_tr, ds) & (True if lab is None else (tr["l1"].to_numpy() == lab))
            mv = np.isin(d_va, ds) & (True if lab is None else (va["l1"].to_numpy() == lab))
            r = _one(X_tr[mt], d_tr[mt], X_va[mv], d_va[mv], names, cat, out["rounds"],
                     int(cfg.get("threads", 6)), int(cfg.get("model_seed", 42)))
            if "top_features_gain_share" in r:
                r["top_features_gain_share"] = [[disp[k], v] for k, v in r["top_features_gain_share"]]
            out["scenarios"][sname][subset] = r
            if "balanced_accuracy" in r:
                log(f"sonda {sname}/{subset}: exactitud equilibrada {r['balanced_accuracy']:.4f} "
                    f"(azar {r['chance_balanced_accuracy']:.3f})")
    out["seconds"] = round(time.time() - t0, 1)
    guard.safe_write_text(Path(odir) / "provenance_probe.json", json.dumps(out, indent=1, ensure_ascii=False))
    return out

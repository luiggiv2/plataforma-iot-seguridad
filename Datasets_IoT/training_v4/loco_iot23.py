"""
Validación cruzada dejando una captura fuera (LOCO) en IoT-23, nivel 1.

Por cada captura de IoT-23 de train o validación de la partición (las de test siguen
selladas) se entrena L1 sin esa captura y se evalúa en ella:

  train   grupos de train de las otras fuentes (igual que la corrida de referencia)
          + todos los grupos de IoT-23 de train y validación salvo la captura apartada
  prueba  todos los vectores únicos de la captura apartada (todas sus filas, sin muestrear)

Mismo muestreo, mismos modelos y misma parada que la configuración (LightGBM con CV por
grupos dentro de train; Random Forest). Umbral fijo 0,5 sobre la probabilidad sin calibrar:
nada se ajusta mirando la captura apartada. Se informa FPR y FNR por captura (algunas son
solo benignas), ponderado por vectores únicos y por filas, y un agregado.

Los modelos y la muestra de cada vuelta se borran al terminarla; quedan las métricas
(`output_v4/loco_iot23/<run_id>/<captura>.json`) y el informe.

Uso: python -m training_v4.loco_iot23 --config training_v4/config_v4b.json
"""

from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

from . import cache, experiment, guard, lgbdata, preprocess, quotas, sampling, schema, splits, train, uniq

IOT23 = "IoT-23"
THRESHOLD = 0.5


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def folds_plan(cfg: dict, output_root: Path) -> tuple[list[str], dict[str, list[str]], list[str]]:
    """(grupos de train de las otras fuentes, {captura: grupos} de IoT-23 en train+validación, capturas de test)."""
    g = splits.load_assignment(output_root, cfg["split_id"])
    g = g[g.dataset.isin(cfg["sources"])]
    others = sorted(g.loc[(g.dataset != IOT23) & (g.partition == "train"), "group_id"].unique())
    iot = g[(g.dataset == IOT23)]
    caps = {c: sorted(d.group_id.unique()) for c, d in iot[iot.partition != "test"].groupby("capture_id")}
    sealed = sorted(iot.loc[iot.partition == "test", "capture_id"].unique())
    return others, caps, sealed


def _rates(y: np.ndarray, pred: np.ndarray, w: np.ndarray) -> dict:
    neg, pos = y == 0, y == 1
    fp, tn = float(w[neg & (pred == 1)].sum()), float(w[neg & (pred == 0)].sum())
    fn, tp = float(w[pos & (pred == 0)].sum()), float(w[pos & (pred == 1)].sum())
    out = {"fpr": fp / (fp + tn) if fp + tn else None, "fnr": fn / (fn + tp) if fn + tp else None,
           "fp": fp, "tn": tn, "fn": fn, "tp": tp}
    if neg.any() and pos.any():
        f1 = []
        for a, b, c in ((tp, fp, fn), (tn, fn, fp)):        # F1 de la clase 1 y de la clase 0
            f1.append(2 * a / (2 * a + b + c) if (2 * a + b + c) else 0.0)
        out["f1_macro"] = float(np.mean(f1))
    return out


def evaluate(p: np.ndarray, y: np.ndarray, n_rows: np.ndarray) -> dict:
    pred = (p >= THRESHOLD).astype(np.int8)
    res = {"por_vector": _rates(y, pred, np.ones(len(y))), "por_filas": _rates(y, pred, n_rows.astype(np.float64))}
    if (y == 0).any() and (y == 1).any():
        res["roc_auc"] = float(roc_auc_score(y, p))
    return res


def run_fold(cfg: dict, cache_root: Path, output_root: Path, capture: str, train_groups: list[str],
             test_groups: list[str], work: Path, con, preds_path: Path | None = None) -> dict:
    s = cfg["sampling"]
    contract = schema.get_contract(cfg["contract"])
    threads, seed = int(cfg.get("threads", 6)), int(cfg.get("model_seed", 42))
    usrc = uniq.sql_source(cache_root, cfg["sources"])
    t0 = time.time()
    # Muestra de train de esta vuelta (mismo muestreo que la corrida de referencia)
    cells = sampling.cell_capacity(con, usrc, train_groups, s.get("include_not_observable", False), s.get("quarantine"))
    cells = quotas.allocate(cells, s["train_budget"], benign_fraction=s.get("benign_fraction", 0.5),
                            max_imbalance_ratio=s.get("max_imbalance_ratio", 4.0),
                            redistribute_across_datasets=s.get("redistribute_across_datasets", False))
    tpath = work / "train.parquet"
    samp = sampling.draw(con, usrc, cells, tpath, contract, seed=int(s["seed"]), collapse_groups=True,
                         weight_mode=s.get("count_weight", "log1p"), weight_cap=float(s.get("count_cap", 100)))
    tr = lgbdata.read_columns(tpath, ["dataset", "group_id", "l1", "w_l1"])
    iot_l1 = tr.loc[tr.dataset == IOT23, "l1"].to_numpy()
    n_ben, n_mal = int((iot_l1 == 0).sum()), int((iot_l1 == 1).sum())
    log(f"  muestra: {len(tr):,} vectores (IoT-23 benigno {n_ben:,}, malicioso {n_mal:,}), "
        f"{time.time() - t0:.0f} s")
    y = tr["l1"].to_numpy().astype(np.int8)
    # LightGBM L1: número de árboles elegido con CV por grupos dentro del train de ESTA vuelta
    seq = lgbdata.ParquetSequence(tpath, contract, batch_size=int(cfg.get("batch_rows", 65536)))
    lgb_model, lgb_info = train.fit_lgb(seq, y, tr["w_l1"].to_numpy(), tr["dataset"].to_numpy(),
                                        tr["group_id"].to_numpy(), cfg["lgb_l1"], contract,
                                        stopping=cfg.get("lgb_stopping"), threads=threads, seed=seed, log=log)
    # Random Forest L1 (como en train.run)
    rf_cfg = cfg["rf"]
    n_ram = min(len(tr), int(rf_cfg["max_rows_in_ram"]))
    X_tr = lgbdata.load_matrix(tpath, contract, limit=n_ram, max_gib=2.5)
    pre = preprocess.PreprocessorV4(cfg["contract"]).fit(X_tr, partition="train")
    pre.transform(X_tr, inplace=True)
    t1 = time.time()
    rf = RandomForestClassifier(n_estimators=int(rf_cfg["n_estimators"]),
                                max_samples=min(int(rf_cfg["max_samples"]), n_ram),
                                min_samples_leaf=int(rf_cfg["min_samples_leaf"]), max_features=rf_cfg["max_features"],
                                max_depth=rf_cfg.get("max_depth"), bootstrap=True, n_jobs=threads, random_state=seed)
    rf.fit(X_tr, y[:n_ram], sample_weight=tr["w_l1"].to_numpy()[:n_ram])
    rf_seconds = round(time.time() - t1, 1)
    del X_tr
    # Prueba: todos los vectores únicos de la captura apartada
    con.execute("CREATE OR REPLACE TEMP TABLE held(group_id VARCHAR)")
    con.execute("INSERT INTO held SELECT unnest(?)", [test_groups])
    feats = ", ".join(schema._q(c) for c in contract.stored_features)
    ev = con.execute(f"""SELECT source_file, feat_hash, l1, l2_family, n_rows, {feats} FROM {usrc} u
                         SEMI JOIN held h ON u.group_id = h.group_id WHERE l1 >= 0""").to_arrow_table()
    X = lgbdata.to_matrix(ev, contract)
    yv = ev.column("l1").to_numpy().astype(np.int8)
    nr = ev.column("n_rows").to_numpy()
    p_lgb = lgb_model.predict(X, num_threads=threads)
    p_rf = rf.predict_proba(pre.transform(X))[:, list(rf.classes_).index(1)]
    fam = pd.Series(ev.column("l2_family").to_numpy(zero_copy_only=False))
    if preds_path is not None:                       # una fila por vector único: para unir con la caché de filas
        guard.assert_writable(preds_path)
        pq.write_table(ev.select(["source_file", "feat_hash", "l1", "l2_family", "n_rows"])
                       .append_column("p_lgb", pa.array(p_lgb)).append_column("p_rf", pa.array(p_rf)), preds_path)
    res = {
        "capture": capture, "n_groups": len(test_groups), "n_vectors": int(len(yv)),
        "n_benign_vectors": int((yv == 0).sum()), "n_malicious_vectors": int((yv == 1).sum()),
        "n_benign_rows": int(nr[yv == 0].sum()), "n_malicious_rows": int(nr[yv == 1].sum()),
        "families": fam[yv == 1].value_counts().to_dict(),
        "lgb": evaluate(p_lgb, yv, nr), "rf": evaluate(p_rf, yv, nr),
        "or": evaluate(np.maximum(p_lgb, p_rf), yv, nr),
        "train": {"n_vectors": int(len(tr)), "iot23_benign": n_ben, "iot23_malicious": n_mal,
                  "lgb_trees": lgb_info["best_iteration"], "lgb_stopping": {k: lgb_info["stopping"].get(k) for k in
                  ("method", "metric", "selected_rounds", "best_cv_iteration")},
                  "rf_seconds": rf_seconds, "sample_files": samp["n_source_files"]},
        "threshold": THRESHOLD, "seconds": round(time.time() - t0, 1),
    }
    return res


def report(results: list[dict], cfg: dict, sealed: list[str], odir: Path) -> None:
    def fmt(x):
        return "-" if x is None else f"{x:.3f}"
    rows, pooled = [], {m: {"fp": 0.0, "tn": 0.0, "fn": 0.0, "tp": 0.0} for m in ("lgb", "rf", "or")}
    pooled_r = {m: {"fp": 0.0, "tn": 0.0, "fn": 0.0, "tp": 0.0} for m in ("lgb", "rf", "or")}
    for r in sorted(results, key=lambda r: r["capture"]):
        for m in pooled:
            for k in pooled[m]:
                pooled[m][k] += r[m]["por_vector"][k]
                pooled_r[m][k] += r[m]["por_filas"][k]
        rows.append(r)
    L = [f"# IoT-23: validación cruzada dejando una captura fuera ({cfg['run_id']})", "",
         f"Partición `{cfg['split_id']}`; {len(results)} capturas de train y validación. Las de test siguen selladas: "
         f"{', '.join(c.replace('IoT-23|', '') for c in sealed)}. Umbral fijo {THRESHOLD} sin calibrar; LightGBM con CV por "
         "grupos dentro del train de cada vuelta. FPR y FNR sobre vectores únicos (entre paréntesis, ponderado por filas).", "",
         "| Captura | Benignos | Maliciosos | Familias | LGB FPR | LGB FNR | RF FPR | RF FNR | OR FPR | OR FNR | ROC-AUC LGB | Árboles |",
         "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        c = r["capture"].replace("IoT-23|", "").replace("CTU-IoT-Malware-Capture-", "M").replace("CTU-Honeypot-Capture-", "H")
        fams = ", ".join(f"{k} {v:,}" for k, v in sorted(r["families"].items(), key=lambda kv: -kv[1]))
        cell = lambda m, k: f"{fmt(r[m]['por_vector'][k])} ({fmt(r[m]['por_filas'][k])})"  # noqa: E731
        L.append(f"| {c} | {r['n_benign_vectors']:,} | {r['n_malicious_vectors']:,} | {fams} | {cell('lgb', 'fpr')} | "
                 f"{cell('lgb', 'fnr')} | {cell('rf', 'fpr')} | {cell('rf', 'fnr')} | {cell('or', 'fpr')} | {cell('or', 'fnr')} | "
                 f"{fmt(r['lgb'].get('roc_auc'))} | {r['train']['lgb_trees']} |")
    summ = {}
    for m in ("lgb", "rf", "or"):
        fprs = [r[m]["por_vector"]["fpr"] for r in rows if r[m]["por_vector"]["fpr"] is not None]
        fnrs = [r[m]["por_vector"]["fnr"] for r in rows if r[m]["por_vector"]["fnr"] is not None]
        P, Pr = pooled[m], pooled_r[m]
        summ[m] = {"fpr_mediana": float(np.median(fprs)), "fpr_peor": float(max(fprs)),
                   "fnr_mediana": float(np.median(fnrs)), "fnr_peor": float(max(fnrs)),
                   "fpr_agregado": P["fp"] / (P["fp"] + P["tn"]), "fnr_agregado": P["fn"] / (P["fn"] + P["tp"]),
                   "fpr_agregado_filas": Pr["fp"] / (Pr["fp"] + Pr["tn"]), "fnr_agregado_filas": Pr["fn"] / (Pr["fn"] + Pr["tp"]),
                   "capturas_con_fpr_mayor_10pct": int(sum(f > 0.10 for f in fprs)),
                   "capturas_con_fnr_mayor_10pct": int(sum(f > 0.10 for f in fnrs))}
    L += ["", "| Modelo | FPR mediana | FPR peor | FNR mediana | FNR peor | FPR agregado (filas) | FNR agregado (filas) | Capturas FPR > 10 % | Capturas FNR > 10 % |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m, s in summ.items():
        L.append(f"| {m} | {fmt(s['fpr_mediana'])} | {fmt(s['fpr_peor'])} | {fmt(s['fnr_mediana'])} | {fmt(s['fnr_peor'])} | "
                 f"{fmt(s['fpr_agregado'])} ({fmt(s['fpr_agregado_filas'])}) | {fmt(s['fnr_agregado'])} ({fmt(s['fnr_agregado_filas'])}) | "
                 f"{s['capturas_con_fpr_mayor_10pct']} | {s['capturas_con_fnr_mayor_10pct']} |")
    guard.safe_write_text(odir / "report.md", "\n".join(L) + "\n")
    guard.safe_write_text(odir / "report.json", json.dumps({"run_id": cfg["run_id"], "split_id": cfg["split_id"],
                          "threshold": THRESHOLD, "sealed_test_captures": sealed, "summary": summ, "folds": rows},
                          indent=1, ensure_ascii=False, default=float))
    log(f"informe en {odir / 'report.md'}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="loco_iot23", description=__doc__.split("\n")[1])
    ap.add_argument("--config", required=True)
    ap.add_argument("--only", action="append", help="solo esta captura (repetible)")
    ap.add_argument("--memory-limit", default="4GB")
    ap.add_argument("--save-preds", action="store_true",
                    help="repite las vueltas pedidas con --only y guarda la probabilidad por vector en predicciones/; "
                         "no toca los JSON ni el informe ya guardados")
    a = ap.parse_args(argv)
    if a.save_preds and not a.only:
        raise SystemExit("--save-preds exige --only")
    cfg = experiment.load_config(a.config, None)
    if IOT23 not in cfg["sources"]:
        raise SystemExit("La configuración no incluye IoT-23")
    cache_root = guard.resolve_cache_root(cfg.get("cache_root"))
    odir = guard.safe_mkdir(guard.OUTPUT_ROOT / "loco_iot23" / cfg["run_id"])
    if a.save_preds:
        odir = guard.safe_mkdir(odir / "predicciones")
    work_root = guard.safe_mkdir(guard.CACHE_ROOT / "loco_iot23" / cfg["run_id"])
    others, caps, sealed = folds_plan(cfg, guard.OUTPUT_ROOT)
    con = cache.connect(work_root / "tmp", int(cfg.get("threads", 6)), a.memory_limit)
    results = []
    todo = [c for c in caps if not a.only or c.replace("IoT-23|", "") in a.only or c in a.only]
    log(f"LOCO IoT-23: {len(todo)} capturas; test sellado: {sealed}")
    with guard.RssMonitor(limit_gib=9.0):
        for i, c in enumerate(sorted(todo)):
            out = odir / (c.replace("IoT-23|", "") + ".json")
            if out.exists():
                results.append(json.loads(out.read_text()))
                continue
            log(f"[{i + 1}/{len(todo)}] fuera: {c}")
            work = guard.safe_mkdir(work_root / c.replace("IoT-23|", ""))
            train_groups = others + [g for cc, gs in caps.items() if cc != c for g in gs]
            preds = odir / (c.replace("IoT-23|", "") + ".parquet") if a.save_preds else None
            r = run_fold(cfg, cache_root, guard.OUTPUT_ROOT, c, train_groups, caps[c], work, con, preds)
            guard.safe_write_text(out, json.dumps(r, indent=1, ensure_ascii=False, default=float))
            shutil.rmtree(work)
            results.append(r)
            v = r["lgb"]["por_vector"]
            log(f"  {c}: LGB FPR {v['fpr']} FNR {v['fnr']} ({r['seconds']} s)")
    if not a.only:
        report(results, cfg, sealed, odir)


if __name__ == "__main__":
    main()

"""
Reglas de combinación de L1 y umbrales, elegidos sobre validación. No reentrena: usa los
modelos guardados de una corrida y su muestra de validación.

    python -m training_v4.combine --run-id final_v4c_20261130

Protocolo (igual que `train.crossfit_l1`): la validación se parte en 2 mitades POR GRUPO
(`train.group_folds`). En cada mitad se ajustan la calibración isotónica y los umbrales, y se
miden en la otra. Las métricas son de esas predicciones cruzadas («oof»). Los umbrales que se
guardan se ajustan con toda la validación. El test no se abre.

Reglas L1:
  lgb, rf        un modelo, probabilidad calibrada y umbral propio
  or_tesis       la regla del backend de la tesis: RF o LightGBM con `predict` (0,5 sin calibrar)
  or_indiv       OR con el umbral que cada modelo elige por separado (lo que informa `train`)
  or_conjunto    OR con el par de umbrales elegido a la vez
  promedio       media de las dos probabilidades calibradas y un umbral
Criterios de umbral:
  f1             máximo F1-macro medio entre datasets (el de `train`)
  fpr1           mínimo FNR medio con FPR <= 1 % en cada dataset

L2 (familia): umbral por clase con F1 uno-contra-resto en la validación conjunta (el de `train`),
argmax calibrado sin umbrales, y umbrales por clase elegidos por ascenso coordenado sobre el
F1-macro medio entre datasets (la métrica que se informa).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from . import guard, lgbdata, metrics, schema, taxonomy
from .train import (META_COLS, THRESHOLD_GRID, calibrate_l2_apply, calibrate_l2_fit, choose_l2_thresholds,
                    decide_l2, fit_isotonic, group_folds)

guard.disable_bytecode()

FPR_TARGET = 0.01
GRID = THRESHOLD_GRID                       # 0,02 … 0,98
EDGES = np.concatenate([[-np.inf], GRID, [np.inf]])


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ── Conteos por umbral (histogramas acumulados: rápido también en 2 dimensiones) ─────────

def _below_1d(q, mask):
    """n[i] = número de vectores de `mask` con q < GRID[i]."""
    h, _ = np.histogram(q[mask], bins=EDGES)
    return np.cumsum(h)[:-1]


def _below_2d(q1, q2, mask):
    """n[i, j] = número de vectores de `mask` con q1 < GRID[i] y q2 < GRID[j]."""
    h, _, _ = np.histogram2d(q1[mask], q2[mask], bins=[EDGES, EDGES])
    return h.cumsum(0).cumsum(1)[:-1, :-1]


def _counts(below_b, below_m, n_b, n_m):
    """[tp, fp, tn, fn] por umbral; predicción positiva = no estar por debajo."""
    tn, fn = below_b, below_m
    return np.stack([n_m - fn, n_b - tn, tn, fn], axis=-1)


def _ds_idx(ds):
    s = pd.Series(ds)
    return {d: (s == d).to_numpy() for d in sorted(s.unique())}


def _pick(per_ds_counts: list, crit: str):
    """Índice del mejor umbral (o par) según el criterio, a partir de conteos por dataset."""
    m = [metrics.binary_from_counts(c) for c in per_ds_counts]
    f1 = np.mean([x["f1_macro"] for x in m], axis=0)
    if crit == "f1":
        score = f1
    else:
        fpr = np.max([x["fpr"] for x in m], axis=0)
        fnr = np.mean([x["fnr"] for x in m], axis=0)
        ok = fpr <= FPR_TARGET
        score = np.where(ok, -fnr, -1.0 - fpr) if ok.any() else -fpr
    flat = np.argmax(score.ravel() + 1e-9 * f1.ravel())      # desempate: mejor F1
    return np.unravel_index(flat, score.shape)


def choose_1d(q, y, ds, crit):
    per = []
    for msk in _ds_idx(ds).values():
        b, mal = msk & (y == 0), msk & (y == 1)
        per.append(_counts(_below_1d(q, b), _below_1d(q, mal), b.sum(), mal.sum()))
    (i,) = _pick(per, crit)
    return float(GRID[i])


def choose_or(q1, q2, y, ds, crit):
    per = []
    for msk in _ds_idx(ds).values():
        b, mal = msk & (y == 0), msk & (y == 1)
        per.append(_counts(_below_2d(q1, q2, b), _below_2d(q1, q2, mal), b.sum(), mal.sum()))
    i, j = _pick(per, crit)
    return float(GRID[i]), float(GRID[j])


# ── Reglas ──────────────────────────────────────────────────────────────────

RULES = ("lgb", "rf", "or_tesis", "or_indiv", "or_conjunto", "promedio")


def fit_rule(rule, crit, q_lgb, q_rf, y, ds):
    if rule == "lgb":
        return {"t": choose_1d(q_lgb, y, ds, crit)}
    if rule == "rf":
        return {"t": choose_1d(q_rf, y, ds, crit)}
    if rule == "or_indiv":
        return {"t_lgb": choose_1d(q_lgb, y, ds, crit), "t_rf": choose_1d(q_rf, y, ds, crit)}
    if rule == "or_conjunto":
        a, b = choose_or(q_lgb, q_rf, y, ds, crit)
        return {"t_lgb": a, "t_rf": b}
    if rule == "promedio":
        return {"t": choose_1d((q_lgb + q_rf) / 2, y, ds, crit)}
    return {}


def apply_rule(rule, th, q_lgb, q_rf, p_lgb, p_rf):
    """(score, pred). `or_tesis` usa las probabilidades crudas, como el backend."""
    if rule == "lgb":
        return q_lgb, q_lgb >= th["t"]
    if rule == "rf":
        return q_rf, q_rf >= th["t"]
    if rule == "or_tesis":
        return np.maximum(p_lgb, p_rf), (p_lgb >= 0.5) | (p_rf >= 0.5)
    if rule in ("or_indiv", "or_conjunto"):
        return np.maximum(q_lgb, q_rf), (q_lgb >= th["t_lgb"]) | (q_rf >= th["t_rf"])
    m = (q_lgb + q_rf) / 2
    return m, m >= th["t"]


def crossfit(rule, crit, p_lgb, p_rf, y, w, ds, folds):
    score, pred = np.zeros(len(y)), np.zeros(len(y), dtype=bool)
    fold_th = {}
    for f in (0, 1):
        fit, app = folds != f, folds == f
        il, ir = fit_isotonic(p_lgb[fit], y[fit], w[fit]), fit_isotonic(p_rf[fit], y[fit], w[fit])
        th = fit_rule(rule, crit, il.predict(p_lgb[fit]), ir.predict(p_rf[fit]), y[fit], ds[fit])
        s, p = apply_rule(rule, th, il.predict(p_lgb[app]), ir.predict(p_rf[app]), p_lgb[app], p_rf[app])
        score[app], pred[app] = s, p
        fold_th[f] = th
    il, ir = fit_isotonic(p_lgb, y, w), fit_isotonic(p_rf, y, w)
    final = fit_rule(rule, crit, il.predict(p_lgb), ir.predict(p_rf), y, ds)
    return score, pred, {"final": final, "mitades": fold_th}


# ── Bootstrap emparejado por grupo (diferencias entre reglas) ─────────────────

def paired_diff(base: pd.DataFrame, preds: dict, ref: str, n_boot: int, seed: int) -> dict:
    """IC 95 % de (regla − ref) en F1-macro, FPR y FNR domain-macro, mismos grupos remuestreados."""
    rng = np.random.default_rng(seed)
    keys = ("f1_macro", "fpr", "fnr")
    acc = {r: {k: [] for k in keys} for r in preds}
    for d, sub in base.groupby("dataset", sort=True):
        codes, _ = pd.factorize(sub["group_id"])
        G = codes.max() + 1
        idx = metrics._boot_idx(G, n_boot, rng)
        y = sub["y"].to_numpy().astype(bool)
        for r, pr in preds.items():
            p = pr[sub.index.to_numpy()]
            C = np.stack([np.bincount(codes, weights=(m_).astype(float), minlength=G)
                          for m_ in (y & p, ~y & p, ~y & ~p, y & ~p)], axis=1)
            b = metrics.binary_from_counts(C[idx].sum(axis=1))
            for k in keys:
                acc[r][k].append(b[k])
    out = {}
    for r in preds:
        if r == ref:
            continue
        out[r] = {}
        for k in keys:
            diff = np.mean(acc[r][k], axis=0) - np.mean(acc[ref][k], axis=0)
            out[r][k] = {"media": float(diff.mean()), "ci95": metrics._ci(diff)}
    return out


# ── L2 por familia ────────────────────────────────────────────────────────────

def _l2_domain_f1(y, pred, ds, k):
    f = []
    for msk in _ds_idx(ds).values():
        C = metrics.confusion(y[msk], pred[msk], k)
        present = C.sum(axis=1) > 0
        tp = np.diag(C)
        f1 = metrics._div(2 * tp, C.sum(0) + C.sum(1))
        f.append(f1[present].mean())
    return float(np.mean(f))


def choose_l2_domain(Q, y, ds, start, rounds: int = 2):
    """Ascenso coordenado de los umbrales por clase sobre el F1-macro medio entre datasets."""
    th = start.copy()
    grid = np.round(np.arange(0.05, 0.96, 0.05), 2)
    k = Q.shape[1]
    best = _l2_domain_f1(y, decide_l2(Q, th), ds, k)
    for _ in range(rounds):
        for c in range(k):
            for t in grid:
                cand = th.copy()
                cand[c] = t
                s = _l2_domain_f1(y, decide_l2(Q, cand), ds, k)
                if s > best + 1e-9:
                    best, th = s, cand
    return th


def l2_crossfit(P, y, w, ds, folds, variant):
    k = P.shape[1]
    oof = np.zeros(len(y), dtype=np.int64)
    for f in (0, 1):
        fit, app = folds != f, folds == f
        cals = calibrate_l2_fit(P[fit], y[fit], w[fit])
        Qf, Qa = calibrate_l2_apply(cals, P[fit]), calibrate_l2_apply(cals, P[app])
        if variant == "umbral_por_clase":
            th = choose_l2_thresholds(Qf, y[fit])
        elif variant == "argmax_calibrado":
            th = np.ones(k)
        else:
            th = choose_l2_domain(Qf, y[fit], ds[fit], np.ones(k))
        oof[app] = decide_l2(Qa, th)
    cals = calibrate_l2_fit(P, y, w)
    Q = calibrate_l2_apply(cals, P)
    if variant == "umbral_por_clase":
        th = choose_l2_thresholds(Q, y)
    elif variant == "argmax_calibrado":
        th = np.ones(k)
    else:
        th = choose_l2_domain(Q, y, ds, np.ones(k))
    return oof, th


def l2_paired_diff(b2: pd.DataFrame, oofs: dict, ref: str, k: int, n_boot: int, seed: int) -> dict:
    """IC 95 % de la diferencia de F1-macro domain-macro de L2 (variante − ref), mismos grupos."""
    rng = np.random.default_rng(seed)
    acc = {v: [] for v in oofs}
    for d, s in b2.groupby("dataset", sort=True):
        codes, _ = pd.factorize(s["group_id"])
        G = codes.max() + 1
        idx = metrics._boot_idx(G, n_boot, rng)
        ii = s.index.to_numpy()
        for v, pr in oofs.items():
            flat = codes * k * k + s["y"].to_numpy() * k + pr[ii]
            Cg = np.bincount(flat, minlength=G * k * k).reshape(G, k, k).astype(float)
            acc[v].append(metrics.multiclass_from_confusion(Cg[idx].sum(axis=1))["f1_macro"])
    out = {}
    for v in oofs:
        if v != ref:
            diff = np.mean(acc[v], axis=0) - np.mean(acc[ref], axis=0)
            out[v] = {"media": float(diff.mean()), "ci95": metrics._ci(diff)}
    return out


# ── Principal ────────────────────────────────────────────────────────────────

def run(run_id: str, n_boot: int, log=_log) -> dict:
    odir = guard.OUTPUT_ROOT / "runs" / run_id
    cfg = json.loads((odir / "config.json").read_text())
    contract = schema.get_contract(cfg["contract"])
    sample = guard.CACHE_ROOT / "runs" / run_id / "sample" / "validation.parquet"
    mdir = odir / "models"
    cdir = guard.safe_mkdir(odir / "combinacion")
    seed, bseed = int(cfg.get("model_seed", 42)), int(cfg["bootstrap"]["seed"])

    va = lgbdata.read_columns(sample, META_COLS + ["seen_in_train"])
    X = lgbdata.load_matrix(sample, contract, max_gib=2.0)
    log(f"validación: {len(va):,} vectores")
    p_lgb = lgb.Booster(model_file=str(mdir / "l1_lgb.txt")).predict(X, num_threads=6)
    pre = joblib.load(mdir / "preprocessor.joblib")
    Xp = pre.transform(X)
    rf = joblib.load(mdir / "l1_rf.joblib")
    rf.n_jobs = 6
    p_rf = rf.predict_proba(Xp)[:, list(rf.classes_).index(1)]
    del rf
    y = va["l1"].to_numpy().astype(np.int8)
    w = va["w_l1"].to_numpy().astype(np.float64)
    ds = va["dataset"].to_numpy()
    folds = group_folds(va, seed)

    # comprobación: el umbral de LightGBM coincide con el que guardó `train`
    saved = json.loads((odir / "thresholds.json").read_text())["l1"]
    il = fit_isotonic(p_lgb, y, w)
    t_chk = choose_1d(il.predict(p_lgb), y, ds, "f1")
    log(f"umbral LightGBM recalculado {t_chk} (guardado {saved['lgb']})")

    pq.write_table(pa.table({"dataset": ds, "group_id": va["group_id"].to_numpy(), "y": y, "n_rows": va["n_rows"].to_numpy(),
                             "p_lgb": p_lgb.astype(np.float32), "p_rf": p_rf.astype(np.float32), "fold": folds}),
                   guard.assert_writable(cdir / "pred_validacion.parquet"))

    base = va[["dataset", "group_id", "n_rows", "seen_in_train"]].copy()
    base["y"] = y
    res: dict = {"run_id": run_id, "n_validation": int(len(va)), "fpr_objetivo": FPR_TARGET,
                 "umbral_lgb_comprobacion": {"recalculado": t_chk, "guardado": saved["lgb"]}, "l1": {}}
    preds: dict = {}
    for crit in ("f1", "fpr1"):
        for rule in RULES:
            if rule == "or_tesis" and crit == "fpr1":
                continue
            name = rule if rule == "or_tesis" else f"{rule}@{crit}"
            score, pred, th = crossfit(rule, crit, p_lgb, p_rf, y, w, ds, folds)
            d = base.assign(score=score, pred=pred.astype(np.int8))
            rep = metrics.l1_report(d, n_boot=n_boot, seed=bseed)
            rep_rows = metrics.l1_report(d, weight="n_rows", n_boot=0)
            res["l1"][name] = {"umbrales": th, "domain_macro": rep["domain_macro"], "by_dataset": rep["by_dataset"],
                               "por_filas": {"domain_macro": rep_rows["domain_macro"],
                                             "by_dataset": {k: {m: v[m] for m in ("fpr", "fnr", "f1_macro")}
                                                            for k, v in rep_rows["by_dataset"].items()}}}
            preds[name] = pred
            dm = rep["domain_macro"]
            log(f"{name:22s} F1 {dm['f1_macro']:.4f}  FPR {dm['fpr']:.4f}  FNR {dm['fnr']:.4f}  {th['final']}")

    # zona gris de la regla OR: alertas que da un solo modelo
    il, ir = fit_isotonic(p_lgb, y, w), fit_isotonic(p_rf, y, w)
    for name in ("or_tesis", "or_indiv@f1", "or_conjunto@f1", "or_conjunto@fpr1"):
        if name == "or_tesis":
            a, b = p_lgb >= 0.5, p_rf >= 0.5
        else:
            th = res["l1"][name]["umbrales"]["final"]
            a, b = il.predict(p_lgb) >= th["t_lgb"], ir.predict(p_rf) >= th["t_rf"]
        alert = a | b
        solo = a ^ b
        res["l1"][name]["zona_gris"] = {
            "alertas": int(alert.sum()), "de_un_solo_modelo": int(solo.sum()),
            "fraccion_de_alertas": float(solo.sum() / max(alert.sum(), 1)),
            "maliciosas_entre_las_de_un_solo_modelo": float(y[solo].mean()) if solo.any() else None,
            "maliciosas_entre_las_de_ambos": float(y[a & b].mean()) if (a & b).any() else None,
            "solo_lgb": int((a & ~b).sum()), "solo_rf": int((b & ~a).sum()),
            "ataques_que_detecta_un_solo_modelo": float((solo & (y == 1)).sum() / max((alert & (y == 1)).sum(), 1)),
            "nota": "ajuste con toda la validación (descriptivo, no oof)"}

    res["l1_diferencias_vs_lgb@f1"] = paired_diff(base, preds, "lgb@f1", n_boot, bseed)
    res["l1_diferencias_vs_or_tesis"] = paired_diff(base, preds, "or_tesis", n_boot, bseed)

    # ── L2 familia ──
    classes = json.loads((odir / "classes.json").read_text())["l2_family"]
    mv = ((va["l1"] == 1) & ~va["l2_family"].isin(taxonomy.SENTINELS)).to_numpy()
    va2 = va[mv].reset_index(drop=True)
    cidx = {c: i for i, c in enumerate(classes)}
    keep = va2["l2_family"].isin(cidx).to_numpy()
    y2 = np.array([cidx.get(c, 0) for c in va2["l2_family"]], dtype=np.int64)[keep]
    P = lgb.Booster(model_file=str(mdir / "l2_family_lgb.txt")).predict(X[mv], num_threads=6)[keep]
    w2, ds2, f2 = va2["w_l2"].to_numpy()[keep], va2["dataset"].to_numpy()[keep], folds[mv][keep]
    b2 = va2[["dataset", "group_id", "n_rows"]][keep].reset_index(drop=True).assign(y=y2)
    res["l2_family"] = {"clases": classes, "n": int(len(y2)),
                        "n_por_dataset_y_clase": b2.groupby(["dataset", "y"]).size().rename(
                            lambda i: classes[i], level=1).unstack(fill_value=0).to_dict("index")}
    oofs = {}
    for variant in ("umbral_por_clase", "argmax_calibrado", "umbral_domain_macro"):
        oof, th = l2_crossfit(P, y2, w2, ds2, f2, variant)
        oofs[variant] = oof
        rep = metrics.l2_report(b2.assign(pred=oof), classes, n_boot=n_boot, seed=bseed)
        res["l2_family"][variant] = {"umbrales": dict(zip(classes, map(float, th))), "reporte": rep}
        log(f"L2 {variant:20s} domain-macro F1 {rep['domain_macro']['f1_macro']:.4f}")
    res["l2_family"]["diferencias_vs_umbral_por_clase"] = l2_paired_diff(b2, oofs, "umbral_por_clase", len(classes),
                                                                         n_boot, bseed)

    (cdir / "resultados.json").write_text(json.dumps(res, indent=1, ensure_ascii=False, default=float))
    (cdir / "resultados.md").write_text(markdown(res))
    return res


def _ci(x):
    return f"[{x[0]:.3f}; {x[1]:.3f}]"


def markdown(res: dict) -> str:
    L = [f"# Reglas de combinación y umbrales — {res['run_id']}", "",
         f"Validación, {res['n_validation']:,} vectores; métricas cruzadas por mitades de grupos (oof). "
         f"FPR objetivo del criterio `fpr1`: {res['fpr_objetivo']:.0%} en cada dataset.", "",
         "## L1", "",
         "| Regla | F1 domain-macro [IC 95 %] | FPR | FNR | FPR filas | FNR filas | IoT-23 F1 | IoT-23 FPR / FNR | Umbrales (toda la validación) |",
         "|---|---|---:|---:|---:|---:|---:|---|---|"]
    for name, r in res["l1"].items():
        dm, io = r["domain_macro"], r["by_dataset"].get("IoT-23", {})
        rows = r["por_filas"]["domain_macro"]
        ci = _ci(dm["ci95"]["f1_macro"]) if "ci95" in dm else ""
        th = ", ".join(f"{k} {v}" for k, v in r["umbrales"]["final"].items()) or "0,5 crudo"
        L.append(f"| {name} | {dm['f1_macro']:.4f} {ci} | {dm['fpr']:.4f} | {dm['fnr']:.4f} | {rows['fpr']:.4f} | "
                 f"{rows['fnr']:.4f} | {io.get('f1_macro', float('nan')):.4f} | {io.get('fpr', 0):.4f} / {io.get('fnr', 0):.4f} | {th} |")
    for ref_key, title in (("l1_diferencias_vs_lgb@f1", "lgb@f1"), ("l1_diferencias_vs_or_tesis", "or_tesis")):
        L += ["", f"### Diferencia emparejada frente a `{title}` (bootstrap por grupo, IC 95 %)", "",
              "| Regla | Δ F1 | Δ FPR | Δ FNR |", "|---|---|---|---|"]
        for name, d in res[ref_key].items():
            L.append("| " + name + " | " + " | ".join(f"{d[k]['media']:+.4f} {_ci(d[k]['ci95'])}"
                                                      for k in ("f1_macro", "fpr", "fnr")) + " |")
    L += ["", "### Zona gris de la regla OR (alertas de un solo modelo; toda la validación)", ""]
    for name, r in res["l1"].items():
        if "zona_gris" in r:
            z = r["zona_gris"]
            L.append(f"- `{name}`: {z['de_un_solo_modelo']:,} de {z['alertas']:,} alertas "
                     f"({z['fraccion_de_alertas']:.1%}) las da un solo modelo; de ellas son ataque "
                     f"{(z['maliciosas_entre_las_de_un_solo_modelo'] or 0):.1%} (con ambos: "
                     f"{(z['maliciosas_entre_las_de_ambos'] or 0):.1%}). Solo LightGBM {z['solo_lgb']:,}, solo RF "
                     f"{z['solo_rf']:,}; ataques que detecta un solo modelo: {z['ataques_que_detecta_un_solo_modelo']:.2%}.")
    l2 = res["l2_family"]
    L += ["", "## L2 por familia", "", "| Variante | F1 domain-macro [IC 95 %] | por dataset |", "|---|---|---|"]
    for v in ("umbral_por_clase", "argmax_calibrado", "umbral_domain_macro"):
        rep = l2[v]["reporte"]
        dm = rep["domain_macro"]
        ci = _ci(dm["ci95"]["f1_macro"]) if "ci95" in dm else ""
        per = ", ".join(f"{d} {m['f1_macro']:.3f}" for d, m in rep["by_dataset"].items())
        L.append(f"| {v} | {dm['f1_macro']:.4f} {ci} | {per} |")
    L += ["", "Diferencia emparejada frente a `umbral_por_clase` (bootstrap por grupo):", ""]
    for v, d in l2["diferencias_vs_umbral_por_clase"].items():
        L.append(f"- `{v}`: {d['media']:+.4f} {_ci(d['ci95'])}")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="training_v4.combine")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--n-boot", type=int, default=1000)
    a = ap.parse_args(argv)
    run(a.run_id, a.n_boot)
    return 0


if __name__ == "__main__":
    sys.exit(main())

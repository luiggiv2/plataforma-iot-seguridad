"""Evaluación final ÚNICA de `final_v4c_20261130`: test sellado y validación externa.

Aplica la configuración fijada antes de abrir el test (`configuracion_operativa.json`, docs §24)
sin reajustar nada. Plan aprobado por el autor el 2026-12-01 (docs §27-§28).

    verificar   paso 0: el mismo código sobre la muestra de validación debe reproducir las cifras
                ya publicadas (regla OR de `combine`, LightGBM crudo y L2 argmax de `train`).
                No abre nada.
    predecir    pasos 1-3: comprueba el SHA-256 de los modelos, abre el test (un solo uso) y
                predice UNA vez test, Edge-IIoTset y CIC-ToN-IoT (corregidas y publicadas). Guarda
                todas las predicciones; se niega a repetir.
    metricas    pasos 4-5: métricas preregistradas desde las predicciones guardadas (sin modelos).

Decisión de cada flujo (configuración operativa):
  L1   malicioso si RF (sobre X transformada) o LightGBM (X cruda) dan P >= 0,5 sin calibrar.
  L2   familia = argmax(p_calibrada / umbral_de_clase); "ataque desconocido" si max p_calibrada
       < 0,776 (el rechazo se informa aparte, como en validación).
Los vectores `__NOT_OBSERVABLE__` (MITM por ARP) quedan fuera de L1 y L2, como en el muestreo.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import duckdb
import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from . import cache, guard, lgbdata, metrics, schema, splits, taxonomy, uniq
from .train import calibrate_l2_apply, decide_l2

guard.disable_bytecode()

RUN_ID = "final_v4c_20261130"
ODIR = guard.OUTPUT_ROOT / "runs" / RUN_ID
MDIR = ODIR / "models"
EDIR = ODIR / "evaluacion_final"
PDIR = EDIR / "predicciones"
SAMPLE = guard.CACHE_ROOT / "runs" / RUN_ID / "sample"
EXT = guard.CACHE_ROOT / "Validacion_externa"
#: Conjuntos que se predicen: nombre -> (lista de Parquet de únicos, ¿es el test?)
SETS = {
    "test": None,  # se resuelve al abrir el sello
    "Edge-IIoTset": [EXT / "Edge-IIoTset" / "uniq" / "Edge-IIoTset" / "*.parquet"],
    "CIC-ToN-IoT_corregidas": [EXT / "CIC-ToN-IoT" / "uniq" / "corregidas" / "*.parquet"],
    "CIC-ToN-IoT_publicadas": [EXT / "CIC-ToN-IoT" / "uniq" / "publicadas" / "*.parquet"],
}
META = ["dataset", "source_file", "group_id", "l1", "l2_family", "l2_fine", "feat_hash", "n_rows"]
BATCH = 250_000
NOT_OBS = taxonomy.NOT_OBSERVABLE


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ── Modelos ─────────────────────────────────────────────────────────────────

def _art(name: str, odir: Path = ODIR) -> Path:
    """Artefacto de una corrida: los modelos están en `models/`; `thresholds.json`, en la corrida."""
    p = odir / "models" / name
    return p if p.exists() else odir / name


ARTEFACTOS = ("l1_rf.joblib", "l1_lgb.txt", "l2_family_lgb.txt", "preprocessor.joblib", "calibrators.joblib",
              "thresholds.json")


class Modelos:
    """Artefactos de una corrida. La final se verifica contra el SHA-256 de la configuración operativa;
    una ablación (sin configuración operativa) registra el SHA-256 que tiene al evaluarse."""

    def __init__(self, run_id: str = RUN_ID, check_sha: bool = True):
        odir = guard.OUTPUT_ROOT / "runs" / run_id
        mdir = odir / "models"
        self.run_id = run_id
        self.final = run_id == RUN_ID
        self.op = json.loads((ODIR / "configuracion_operativa.json").read_text())
        self.sha = {}
        for name in ARTEFACTOS:
            got = sha256(_art(name, odir))
            if self.final and check_sha and got != self.op["sha256"][name]:
                raise SystemExit(f"SHA-256 de {name} no coincide con la configuración operativa: {got}")
            self.sha[name] = got
        cfg = json.loads((odir / "config.json").read_text())
        self.contract = schema.get_contract(cfg["contract"])
        self.boot_seed = int(cfg["bootstrap"]["seed"])
        self.n_boot = int(cfg["bootstrap"]["n"])
        self.lgb1 = lgb.Booster(model_file=str(mdir / "l1_lgb.txt"))
        self.pre = joblib.load(mdir / "preprocessor.joblib")
        self.rf = joblib.load(mdir / "l1_rf.joblib")
        self.rf.n_jobs = 6
        self.rf_pos = list(self.rf.classes_).index(1)
        self.l2 = lgb.Booster(model_file=str(mdir / "l2_family_lgb.txt"))
        self.cals = joblib.load(mdir / "calibrators.joblib")
        th = json.loads(_art("thresholds.json", odir).read_text())
        self.classes = json.loads((odir / "classes.json").read_text())["l2_family"]
        self.th_l2 = np.array([th["l2_family"]["por_clase"][c] for c in self.classes])
        self.tau = float(th["l2_family"]["rechazo_prob_maxima"])
        self.th_l1 = {"lgb": float(th["l1"]["lgb"]), "rf": float(th["l1"]["rf"])}
        # cada modelo espera exactamente las características de su contrato
        names = lgbdata.lgb_feature_names(self.contract)
        for nm, b in (("l1_lgb", self.lgb1), ("l2_family_lgb", self.l2)):
            if b.feature_name() != names:
                raise SystemExit(f"{run_id}/{nm}: características distintas del contrato {self.contract.name}")
        if self.rf.n_features_in_ != len(names) or self.l2.num_model_per_iteration() != len(self.classes):
            raise SystemExit(f"{run_id}: RF o L2 no cuadran con el contrato o con las clases")
        if self.final:
            op2 = self.op["l2_familia"]
            if dict(zip(self.classes, self.th_l2.tolist())) != op2["umbrales_por_clase"] or \
                    self.tau != op2["rechazo"]["umbral_prob_maxima"]:
                raise SystemExit("thresholds.json no coincide con la configuración operativa")
        if self.op["l1"]["regla"] != "or_tesis":
            raise SystemExit("la configuración operativa no es la regla OR de la tesis")

    def predict(self, X: np.ndarray) -> dict:
        p_lgb = self.lgb1.predict(X, num_threads=6)
        p_rf = self.rf.predict_proba(self.pre.transform(X))[:, self.rf_pos]
        P = self.l2.predict(X, num_threads=6)
        Q = calibrate_l2_apply(self.cals["l2_family_lgb"], P)
        # float64, como en `combine`: en float32 un 0,49999999 pasaría a 0,5 y cambiaría la decisión
        return {"p_lgb": p_lgb.astype(np.float64), "p_rf": p_rf.astype(np.float64),
                "l2_argmax": np.argmax(P, axis=1).astype(np.int8),
                "l2_pred": decide_l2(Q, self.th_l2).astype(np.int8),
                "l2_pmax": Q.max(axis=1).astype(np.float64)}


def predict_parquet(mod: Modelos, sql_from: str, out: Path, where: str = "", con=None) -> dict:
    """Predice por lotes las celdas de `sql_from` y escribe un Parquet con META + predicciones."""
    con = con or duckdb.connect()
    feats = ", ".join(f'"{c}"' for c in mod.contract.stored_features)
    cols = ", ".join(META)
    reader = con.execute(f"SELECT {cols}, {feats} FROM {sql_from} {where}").fetch_record_batch(BATCH)
    tmp = guard.assert_writable(out.with_name("." + out.name + ".tmp"))
    writer, n, t0 = None, 0, time.time()
    for batch in reader:
        t = pa.Table.from_batches([batch])
        pr = mod.predict(lgbdata.to_matrix(t, mod.contract))
        o = t.select(META)
        for k, v in pr.items():
            o = o.append_column(k, pa.array(v))
        if writer is None:
            writer = pq.ParquetWriter(str(tmp), o.schema, compression="zstd")
        writer.write_table(o)
        n += t.num_rows
        log(f"  {out.stem}: {n:,} celdas ({time.time() - t0:.0f} s)")
    if writer is None:
        raise SystemExit(f"{out.stem}: no hay celdas")
    writer.close()
    tmp.replace(out)
    return {"celdas": n, "segundos": round(time.time() - t0, 1), "sha256": sha256(out)}


# ── Paso 0: verificación sobre validación ────────────────────────────────────

def cmd_verificar(args) -> None:
    mod = Modelos()
    log("SHA-256 de los 6 artefactos: coinciden con la configuración operativa")
    va = pd.read_parquet(SAMPLE / "validation.parquet", columns=["dataset", "group_id", "l1", "l2_family", "n_rows"])
    X = lgbdata.load_matrix(SAMPLE / "validation.parquet", mod.contract, max_gib=2.0)
    pr = mod.predict(X)
    y = va["l1"].to_numpy().astype(np.int8)
    d = va[["dataset", "group_id", "n_rows"]].assign(y=y, score=np.maximum(pr["p_lgb"], pr["p_rf"]),
                                                     pred=((pr["p_lgb"] >= 0.5) | (pr["p_rf"] >= 0.5)).astype(np.int8))
    got = {"or_vector": metrics.l1_report(d, n_boot=0)["domain_macro"],
           "or_filas": metrics.l1_report(d, weight="n_rows", n_boot=0)["domain_macro"],
           "lgb_crudo": metrics.l1_report(d.assign(pred=(pr["p_lgb"] >= 0.5).astype(np.int8)), n_boot=0)["domain_macro"]}
    mv = ((va["l1"] == 1) & ~va["l2_family"].isin(taxonomy.SENTINELS)).to_numpy()
    cidx = {c: i for i, c in enumerate(mod.classes)}
    keep = va["l2_family"][mv].isin(cidx).to_numpy()
    b2 = va[mv][keep][["dataset", "group_id"]].assign(y=va["l2_family"][mv][keep].map(cidx).to_numpy(),
                                                      pred=pr["l2_argmax"][mv][keep])
    got["l2_argmax"] = metrics.l2_report(b2, mod.classes, n_boot=0)["domain_macro"]
    comb = json.loads((ODIR / "combinacion" / "resultados.json").read_text())["l1"]["or_tesis"]
    mv_ = json.loads((ODIR / "metrics_validation.json").read_text())
    ref = {"or_vector": comb["domain_macro"], "or_filas": comb["por_filas"]["domain_macro"],
           "lgb_crudo": mv_["l1"]["lgb_raw_umbral_0.5"]["domain_macro"],
           "l2_argmax": mv_["l2_family"]["lgb_argmax"]["domain_macro"]}
    res, ok = {}, True
    for k in ref:
        for m in (("f1_macro",) if k == "l2_argmax" else ("f1_macro", "fpr", "fnr")):
            a, b = float(got[k][m]), float(ref[k][m])
            same = abs(a - b) < 1e-9
            ok &= same
            res[f"{k}.{m}"] = {"script": a, "publicado": b, "igual": same}
            log(f"{k:10s} {m:8s} script {a:.6f}  publicado {b:.6f}  {'OK' if same else 'DISTINTO'}")
    rep = {"fecha": time.strftime("%Y-%m-%dT%H:%M:%S"), "n_validacion": int(len(va)), "reproduce": ok,
           "comparacion": res, "sha256_modelos": mod.sha}
    guard.safe_mkdir(EDIR)
    guard.safe_write_text(EDIR / "paso0_verificacion.json", json.dumps(rep, indent=1, ensure_ascii=False))
    if not ok:
        raise SystemExit("El script NO reproduce la validación: no se abre nada.")
    # ensayo en seco del resto del código de métricas (sin comparar): un error de programación
    # tiene que aparecer aquí, antes de abrir el test
    full = pd.read_parquet(SAMPLE / "validation.parquet", columns=[c for c in META if c != "source_file"])
    full["source_file"] = full["dataset"]
    for k, v in pr.items():
        full[k] = v
    l1_block(full, mod, 5)
    l2_block(full, mod, 5)
    visto_en_train(full, pd.read_parquet(SAMPLE / "train.parquet", columns=["feat_hash"])["feat_hash"].to_numpy())
    por_archivo(full[full["l1"] == 0], mod)
    smoke = guard.assert_writable(EDIR / ".ensayo_predicciones.parquet")
    full.to_parquet(smoke)
    try:
        por_clase_toniot(smoke, mod)
    finally:
        smoke.unlink()
    log("Paso 0 superado: el script reproduce exactamente las cifras de validación y el código de métricas corre.")


# ── Pasos 1-3: predicción única ──────────────────────────────────────────────

def cmd_predecir(args) -> None:
    done = PDIR / "PREDICCIONES.json"
    if done.exists():
        raise SystemExit(f"Las predicciones ya existen ({done}); la evaluación es única. Use `metricas`.")
    if not json.loads((EDIR / "paso0_verificacion.json").read_text()).get("reproduce"):
        raise SystemExit("El paso 0 no está superado.")
    mod = Modelos()
    log("Paso 1: SHA-256 de los 6 artefactos coincide con la configuración operativa")
    guard.safe_mkdir(PDIR)
    split_id = mod.op["particion"]
    parcial = done.with_suffix(".parcial.json")
    if parcial.exists():
        # Reanudación tras una interrupción de ESTE proceso: el test ya se abrió aquí y aún no se ha
        # calculado ninguna métrica. Las predicciones son deterministas; no se vuelve a abrir el sello.
        manifest = json.loads(parcial.read_text())
        groups = splits.partition_groups(guard.OUTPUT_ROOT, "test", split_id, allow_test=True)
        if len(groups) != manifest["n_grupos_test"]:
            raise SystemExit("la reanudación no ve los mismos grupos de test")
        manifest.setdefault("reanudaciones", []).append(time.strftime("%Y-%m-%dT%H:%M:%S"))
        log(f"Reanudando: ya predichos {sorted(manifest['conjuntos'])}")
    else:
        groups = splits.open_sealed_test(guard.OUTPUT_ROOT, f"Evaluación final única de {RUN_ID} con "
                                         "configuracion_operativa.json (plan aprobado por el autor el 2026-12-01)", split_id)
        log(f"Paso 2: test abierto ({split_id}): {len(groups)} grupos; centinela de uso único escrito")
        manifest = {"run_id": RUN_ID, "inicio": time.strftime("%Y-%m-%dT%H:%M:%S"), "sha256_modelos": mod.sha,
                    "split_id": split_id, "n_grupos_test": len(groups), "conjuntos": {}}
        guard.safe_write_text(parcial, json.dumps(manifest, indent=1, ensure_ascii=False))
    cache_root = Path(json.loads((splits.split_dir(guard.OUTPUT_ROOT, split_id) / "split_report.json").read_text())["cache_root"])
    con = cache.connect(guard.CACHE_ROOT / "tmp", 6, "6GB")
    con.execute("CREATE TEMP TABLE tg(group_id VARCHAR)")
    con.execute("INSERT INTO tg SELECT unnest(?)", [groups])
    for name, globs in SETS.items():
        if name in manifest["conjuntos"]:
            continue
        log(f"Paso 3: prediciendo {name}")
        if name == "test":
            src = f"{uniq.sql_source(cache_root)} u"
            where = "WHERE group_id IN (SELECT group_id FROM tg)"
        else:
            src = "read_parquet([" + ", ".join(f"'{cache._sq(str(g))}'" for g in globs) + "], union_by_name=true)"
            where = ""
        manifest["conjuntos"][name] = predict_parquet(mod, src, PDIR / f"{name}.parquet", where, con)
        guard.safe_write_text(done.with_suffix(".parcial.json"), json.dumps(manifest, indent=1, ensure_ascii=False))
    manifest["fin"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    guard.safe_write_text(done, json.dumps(manifest, indent=1, ensure_ascii=False))
    done.with_suffix(".parcial.json").unlink(missing_ok=True)
    log(f"predicciones en {PDIR}")


# ── Pasos 4-5: métricas desde las predicciones ──────────────────────────────

def _rate(mask_num, mask_den, w):
    den = float(w[mask_den].sum())
    return float(w[mask_num & mask_den].sum()) / den if den else None


def l1_block(df: pd.DataFrame, mod: Modelos, nb: int) -> dict:
    """Regla OR (principal), LightGBM y RF solos con sus umbrales calibrados (secundarias), zona gris."""
    y = df["l1"].to_numpy().astype(np.int8)
    a, b = df["p_lgb"].to_numpy() >= 0.5, df["p_rf"].to_numpy() >= 0.5
    base = df[["dataset", "group_id", "n_rows"]].assign(y=y)
    q_lgb = mod.cals["l1_lgb"].predict(df["p_lgb"].to_numpy())
    q_rf = mod.cals["l1_rf"].predict(df["p_rf"].to_numpy())
    variantes = {"or_tesis": (np.maximum(df["p_lgb"], df["p_rf"]).to_numpy(), a | b),
                 "lgb_calibrado": (q_lgb, q_lgb >= mod.th_l1["lgb"]),
                 "rf_calibrado": (q_rf, q_rf >= mod.th_l1["rf"])}
    out = {}
    for name, (score, pred) in variantes.items():
        d = base.assign(score=score, pred=pred.astype(np.int8))
        out[name] = {"por_vector": metrics.l1_report(d, n_boot=nb, seed=mod.boot_seed),
                     "por_filas": metrics.l1_report(d, weight="n_rows", n_boot=nb, seed=mod.boot_seed)}
    alert, solo = a | b, a ^ b
    zg = {}
    for wn, w in (("por_vector", np.ones(len(df))), ("por_filas", df["n_rows"].to_numpy().astype(float))):
        zg[wn] = {"alertas": float(w[alert].sum()), "de_un_solo_modelo": float(w[solo].sum()),
                  "fraccion_de_alertas": float(w[solo].sum() / max(w[alert].sum(), 1)),
                  "maliciosas_entre_las_de_un_solo_modelo": _rate(y == 1, solo, w),
                  "maliciosas_entre_las_de_ambos": _rate(y == 1, a & b, w),
                  "solo_lgb": float(w[a & ~b].sum()), "solo_rf": float(w[b & ~a].sum())}
    out["or_tesis"]["zona_gris"] = zg
    return out


def l2_block(df: pd.DataFrame, mod: Modelos, nb: int) -> dict:
    """L2 familia sobre los maliciosos verdaderos (principal), rechazo y extremo a extremo."""
    cidx = {c: i for i, c in enumerate(mod.classes)}
    mv = ((df["l1"] == 1) & df["l2_family"].isin(cidx)).to_numpy()
    s = df[mv]
    b2 = s[["dataset", "group_id", "n_rows"]].assign(y=s["l2_family"].map(cidx).to_numpy(),
                                                    pred=s["l2_pred"].to_numpy().astype(np.int64))
    out = {"clases": mod.classes, "n_maliciosos_con_familia": int(mv.sum()),
           "n_maliciosos_sin_familia": int(((df["l1"] == 1) & ~df["l2_family"].isin(cidx)).sum()),
           "por_vector": metrics.l2_report(b2, mod.classes, n_boot=nb, seed=mod.boot_seed),
           "por_filas": metrics.l2_report(b2, mod.classes, weight="n_rows", n_boot=nb, seed=mod.boot_seed)}
    rej = s["l2_pmax"].to_numpy() < mod.tau
    ok = b2["y"].to_numpy() == b2["pred"].to_numpy()
    out["rechazo"] = {}
    for wn, w in (("por_vector", np.ones(len(s))), ("por_filas", s["n_rows"].to_numpy().astype(float))):
        out["rechazo"][wn] = {"umbral": mod.tau, "fraccion_rechazada": float(w[rej].sum() / max(w.sum(), 1)),
                              "exactitud_aceptados": _rate(ok, ~rej, w), "exactitud_rechazados": _rate(ok, rej, w)}
    # extremo a extremo: Benigno + familias; lo que la regla OR deja pasar cuenta como "Benigno"
    e_cls = ["Benign"] + mod.classes
    me = ((df["l1"] == 0) | mv).to_numpy()
    e = df[me]
    alert = ((e["p_lgb"] >= 0.5) | (e["p_rf"] >= 0.5)).to_numpy()
    ye = np.where(e["l1"].to_numpy() == 0, 0, e["l2_family"].map(cidx).fillna(-1).to_numpy().astype(int) + 1)
    pe = np.where(alert, e["l2_pred"].to_numpy().astype(int) + 1, 0)
    be = e[["dataset", "group_id", "n_rows"]].assign(y=ye, pred=pe)
    out["extremo_a_extremo"] = {"clases": e_cls,
                                "por_vector": metrics.l2_report(be, e_cls, n_boot=nb, seed=mod.boot_seed),
                                "por_filas": metrics.l2_report(be, e_cls, weight="n_rows", n_boot=nb, seed=mod.boot_seed)}
    return out


def visto_en_train(df: pd.DataFrame, train_hashes: np.ndarray) -> dict:
    seen = np.isin(df["feat_hash"].to_numpy(), train_hashes)
    w = df["n_rows"].to_numpy().astype(float)
    out = {}
    for lab, m in (("todos", np.ones(len(df), bool)), ("benigno", (df["l1"] == 0).to_numpy()),
                   ("malicioso", (df["l1"] == 1).to_numpy())):
        out[lab] = {"por_vector": float(seen[m].mean()) if m.any() else None,
                    "por_filas": float(w[m & seen].sum() / w[m].sum()) if m.any() else None}
    return out


def por_archivo(df: pd.DataFrame, mod: Modelos) -> dict:
    """Edge-IIoTset: detección por PCAP de ataque y FPR por captura normal; familia predicha."""
    out = {}
    for f, s in df.groupby("source_file", sort=True):
        alert = ((s["p_lgb"] >= 0.5) | (s["p_rf"] >= 0.5)).to_numpy()
        w = s["n_rows"].to_numpy().astype(float)
        mal = bool((s["l1"] == 1).all())
        r = {"tipo": "ataque" if mal else "normal", "familia": s["l2_family"].iloc[0],
             "celdas": int(len(s)), "filas": int(w.sum()),
             ("deteccion" if mal else "fpr"): {"por_vector": float(alert.mean()), "por_filas": float(w[alert].sum() / w.sum())}}
        if mal and s["l2_family"].iloc[0] in mod.classes:
            pred = np.array(mod.classes)[s["l2_pred"].to_numpy()]
            r["familia_correcta"] = {"por_vector": float((pred == s["l2_family"]).mean()),
                                     "por_filas": float(w[pred == s["l2_family"].to_numpy()].sum() / w.sum())}
            r["familia_predicha_por_filas"] = {c: float(w[pred == c].sum() / w.sum()) for c in mod.classes if (pred == c).any()}
        out[f] = r
    return out


def por_clase_toniot(pred_path: Path, mod: Modelos) -> dict:
    """CIC-ToN-IoT corregidas: detección por clase publicada (xss, password...), desde las filas."""
    rows = EXT / "CIC-ToN-IoT" / "rows" / "corregidas" / "CIC-ToN-IoT.parquet"
    con = duckdb.connect()
    cls = ", ".join(f"'{c}'" for c in mod.classes)
    q = f"""
    WITH p AS (SELECT DISTINCT feat_hash, (p_lgb >= 0.5 OR p_rf >= 0.5) AS alerta, l2_pred
               FROM read_parquet('{cache._sq(str(pred_path))}')),
         r AS (SELECT detailed_raw, l1, l2_family, group_id, feat_hash FROM read_parquet('{cache._sq(str(rows))}'))
    SELECT r.detailed_raw, any_value(r.l2_family) AS familia, count(*) AS filas,
           count(DISTINCT (r.group_id, r.feat_hash)) AS vectores,
           avg(p.alerta::INT) AS alerta_por_filas,
           avg(CASE WHEN r.l2_family IN ({cls}) THEN ([{cls}][p.l2_pred + 1] = r.l2_family)::INT END) AS familia_correcta_por_filas
    FROM r JOIN p USING (feat_hash) GROUP BY 1 ORDER BY filas DESC"""
    return {r[0]: {"familia": r[1], "filas": int(r[2]), "vectores": int(r[3]), "alerta_por_filas": float(r[4]),
                   "familia_correcta_por_filas": None if r[5] is None else float(r[5])}
            for r in con.execute(q).fetchall()}


def cmd_metricas(args) -> None:
    man = json.loads((PDIR / "PREDICCIONES.json").read_text())
    mod = Modelos()
    for name, info in man["conjuntos"].items():
        if sha256(PDIR / f"{name}.parquet") != info["sha256"]:
            raise SystemExit(f"las predicciones de {name} cambiaron desde que se escribieron")
    nb = args.n_boot if args.n_boot is not None else mod.n_boot
    train_hashes = pd.read_parquet(SAMPLE / "train.parquet", columns=["feat_hash"])["feat_hash"].to_numpy()
    res = {"run_id": RUN_ID, "generado": time.strftime("%Y-%m-%dT%H:%M:%S"), "n_boot": nb,
           "predicciones": man, "conjuntos": {}}
    for name in man["conjuntos"]:
        df = pd.read_parquet(PDIR / f"{name}.parquet")
        n_no_obs = int((df["l2_family"] == NOT_OBS).sum())
        df = df[df["l2_family"] != NOT_OBS].reset_index(drop=True)
        log(f"métricas de {name}: {len(df):,} celdas ({n_no_obs:,} no observables fuera)")
        r = {"celdas": int(len(df)), "filas": int(df["n_rows"].sum()), "celdas_no_observables_fuera": n_no_obs,
             "l1": l1_block(df, mod, nb), "l2_familia": l2_block(df, mod, nb),
             "visto_en_train": visto_en_train(df, train_hashes)}
        if name == "Edge-IIoTset":
            r["por_pcap"] = por_archivo(df, mod)
        if name == "CIC-ToN-IoT_corregidas":
            r["por_clase_publicada"] = por_clase_toniot(PDIR / f"{name}.parquet", mod)
        res["conjuntos"][name] = r
        dm = r["l1"]["or_tesis"]["por_vector"]["domain_macro"]
        log(f"  L1 OR por vector: F1 {dm['f1_macro']:.4f}  FPR {dm['fpr']:.4f}  FNR {dm['fnr']:.4f}")
    guard.safe_write_text(EDIR / "resultados.json", json.dumps(res, indent=1, ensure_ascii=False, default=float))
    guard.safe_write_text(EDIR / "resultados.md", markdown(res))
    log(f"resultados en {EDIR}/resultados.md")


def _f(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}"


def _ci(m, k):
    c = m.get("ci95", {}).get(k)
    return f" [{c[0]:.3f}; {c[1]:.3f}]" if c else ""


def markdown(res: dict) -> str:
    L = [f"# Evaluación final única de `{RUN_ID}`", "",
         f"Generado: {res['generado']}. Configuración operativa fijada el 2026-11-30 (docs §24); nada se reajustó. "
         f"IC 95 % por bootstrap de grupos ({res['n_boot']} réplicas).", "",
         "## L1, regla OR (principal)", "",
         "| Conjunto | Dataset | Peso | F1-macro [IC 95 %] | FPR [IC 95 %] | FNR [IC 95 %] | Celdas | Grupos |",
         "|---|---|---|---|---|---|---:|---:|"]
    for name, r in res["conjuntos"].items():
        for peso in ("por_vector", "por_filas"):
            rep = r["l1"]["or_tesis"][peso]
            for d, m in rep["by_dataset"].items():
                L.append(f"| {name} | {d} | {peso.replace('_', ' ')} | {_f(m['f1_macro'])}{_ci(m, 'f1_macro')} | "
                         f"{_f(m['fpr'], 4)}{_ci(m, 'fpr')} | {_f(m['fnr'], 4)}{_ci(m, 'fnr')} | {m['n']:,} | {m['n_groups']} |")
            if len(rep["by_dataset"]) > 1:
                dm = rep["domain_macro"]
                L.append(f"| {name} | **domain-macro** | {peso.replace('_', ' ')} | **{_f(dm['f1_macro'])}**{_ci(dm, 'f1_macro')} | "
                         f"{_f(dm['fpr'], 4)}{_ci(dm, 'fpr')} | {_f(dm['fnr'], 4)}{_ci(dm, 'fnr')} | | |")
    L += ["", "## L1, secundarias (por vector, domain-macro)", "", "| Conjunto | LightGBM calibrado F1 / FPR / FNR | RF calibrado F1 / FPR / FNR | Zona gris: % alertas de un solo modelo (maliciosas entre ellas) |",
          "|---|---|---|---|"]
    for name, r in res["conjuntos"].items():
        g = [r["l1"][v]["por_vector"]["domain_macro"] for v in ("lgb_calibrado", "rf_calibrado")]
        zg = r["l1"]["or_tesis"]["zona_gris"]["por_vector"]
        L.append(f"| {name} | " + " | ".join(f"{_f(x['f1_macro'])} / {_f(x['fpr'], 4)} / {_f(x['fnr'], 4)}" for x in g)
                 + f" | {100 * zg['fraccion_de_alertas']:.2f} % ({_f(zg['maliciosas_entre_las_de_un_solo_modelo'])}) |")
    L += ["", "## L2 familia sobre maliciosos verdaderos (principal)", "",
          "| Conjunto | Dataset | F1-macro por vector [IC 95 %] | F1-macro por filas | Rechazo por vector (exactitud aceptados / rechazados) |",
          "|---|---|---|---|---|"]
    for name, r in res["conjuntos"].items():
        l2 = r["l2_familia"]
        rj = l2["rechazo"]["por_vector"]
        for d, m in l2["por_vector"]["by_dataset"].items():
            mf = l2["por_filas"]["by_dataset"][d]
            L.append(f"| {name} | {d} | {_f(m['f1_macro'])}{_ci(m, 'f1_macro')} | {_f(mf['f1_macro'])} | "
                     f"{100 * rj['fraccion_rechazada']:.1f} % ({_f(rj['exactitud_aceptados'])} / {_f(rj['exactitud_rechazados'])}) |")
        if len(l2["por_vector"]["by_dataset"]) > 1:
            dm = l2["por_vector"]["domain_macro"]
            L.append(f"| {name} | **domain-macro** | **{_f(dm['f1_macro'])}**{_ci(dm, 'f1_macro')} | "
                     f"{_f(l2['por_filas']['domain_macro']['f1_macro'])} | |")
    L += ["", "Por familia (por vector, recall / precisión / soporte):", ""]
    for name, r in res["conjuntos"].items():
        for d, m in r["l2_familia"]["por_vector"]["by_dataset"].items():
            L.append(f"- {name} / {d}: " + "; ".join(
                f"{c} {_f(v['recall'], 2)}/{_f(v['precision'], 2)}/{int(v['support']):,}" for c, v in m["per_class"].items()))
    L += ["", "## L2 de extremo a extremo (Benigno + familias; F1-macro por vector)", ""]
    for name, r in res["conjuntos"].items():
        e = r["l2_familia"]["extremo_a_extremo"]["por_vector"]
        L.append(f"- {name}: " + "; ".join(f"{d} {_f(m['f1_macro'])}" for d, m in e["by_dataset"].items()))
    L += ["", "## Vectores idénticos a vectores de entrenamiento", "",
          "| Conjunto | Todos (vector / filas) | Benigno | Malicioso |", "|---|---|---|---|"]
    for name, r in res["conjuntos"].items():
        v = r["visto_en_train"]
        L.append(f"| {name} | " + " | ".join(f"{_f(v[k]['por_vector'])} / {_f(v[k]['por_filas'])}" for k in ("todos", "benigno", "malicioso")) + " |")
    if "Edge-IIoTset" in res["conjuntos"]:
        L += ["", "## Edge-IIoTset por PCAP", "",
              "| PCAP | Tipo | Familia | Filas | Detección o FPR (vector / filas) | Familia correcta (vector / filas) | Familia predicha más frecuente (filas) |",
              "|---|---|---|---:|---|---|---|"]
        for f, r in res["conjuntos"]["Edge-IIoTset"]["por_pcap"].items():
            k = "deteccion" if r["tipo"] == "ataque" else "fpr"
            fc = r.get("familia_correcta")
            top = max(r.get("familia_predicha_por_filas", {}).items(), key=lambda x: x[1], default=None)
            L.append(f"| {f} | {r['tipo']} | {r['familia']} | {r['filas']:,} | {k} {_f(r[k]['por_vector'])} / {_f(r[k]['por_filas'])} | "
                     f"{(_f(fc['por_vector']) + ' / ' + _f(fc['por_filas'])) if fc else '—'} | "
                     f"{(top[0] + ' ' + _f(top[1], 2)) if top else '—'} |")
    if "CIC-ToN-IoT_corregidas" in res["conjuntos"]:
        L += ["", "## CIC-ToN-IoT (corregidas) por clase publicada", "",
              "| Clase | Familia | Filas | Vectores | Alerta L1 (filas) | Familia correcta (filas) |", "|---|---|---:|---:|---|---|"]
        for c, r in res["conjuntos"]["CIC-ToN-IoT_corregidas"]["por_clase_publicada"].items():
            L.append(f"| {c} | {r['familia']} | {r['filas']:,} | {r['vectores']:,} | {_f(r['alerta_por_filas'])} | {_f(r['familia_correcta_por_filas'])} |")
    return "\n".join(L) + "\n"


# ── Análisis exploratorio declarado: ablaciones en la validación externa (docs §29) ──

ABLACIONES = ("final_v4c_sinventana_20261130", "final_v4c_sinunsw_20261130")
ADIR = EDIR / "ablaciones"
CELL_KEYS = ["dataset", "source_file", "group_id", "l1", "l2_family", "l2_fine", "feat_hash"]


def cmd_ablaciones(args) -> None:
    from .combine import paired_diff
    reglas = EDIR / "ablaciones_reglas.json"
    if not reglas.exists():
        raise SystemExit("Falta la declaración previa de reglas (ablaciones_reglas.json).")
    final = json.loads((EDIR / "resultados.json").read_text())
    externos = [k for k in SETS if k != "test"]
    res = {"generado": time.strftime("%Y-%m-%dT%H:%M:%S"), "reglas": json.loads(reglas.read_text()),
           "reglas_sha256": sha256(reglas), "corridas": {}}
    con = cache.connect(guard.CACHE_ROOT / "tmp", 6, "6GB")
    for run in ABLACIONES:
        mod = Modelos(run)
        nb = mod.n_boot
        pdir = guard.safe_mkdir(ADIR / run / "predicciones")
        man_path = pdir / "PREDICCIONES.json"
        if man_path.exists():
            man = json.loads(man_path.read_text())
            log(f"{run}: predicciones ya hechas; solo se recalculan las métricas")
        else:
            man = {"run_id": run, "inicio": time.strftime("%Y-%m-%dT%H:%M:%S"), "sha256_modelos": mod.sha, "conjuntos": {}}
            for name in externos:
                log(f"{run}: prediciendo {name}")
                src = "read_parquet([" + ", ".join(f"'{cache._sq(str(g))}'" for g in SETS[name]) + "], union_by_name=true)"
                man["conjuntos"][name] = predict_parquet(mod, src, pdir / f"{name}.parquet", "", con)
            guard.safe_write_text(man_path, json.dumps(man, indent=1, ensure_ascii=False))
        r = {"contrato": mod.contract.name, "n_caracteristicas": len(mod.contract.model_features),
             "clases_l2": mod.classes, "rechazo_l2": mod.tau, "predicciones": man, "conjuntos": {}}
        for name in externos:
            df = pd.read_parquet(pdir / f"{name}.parquet")
            df = df[df["l2_family"] != NOT_OBS].reset_index(drop=True)
            log(f"{run}: métricas de {name} ({len(df):,} celdas)")
            b = {"l1": l1_block(df, mod, nb), "l2_familia": l2_block(df, mod, nb)}
            if name == "Edge-IIoTset":
                b["por_pcap"] = por_archivo(df, mod)
            if name == "CIC-ToN-IoT_corregidas":
                b["por_clase_publicada"] = por_clase_toniot(pdir / f"{name}.parquet", mod)
            fm = pd.read_parquet(PDIR / f"{name}.parquet", columns=CELL_KEYS + ["p_lgb", "p_rf"])
            fm = fm[fm["l2_family"] != NOT_OBS]
            m = fm.merge(df[CELL_KEYS + ["p_lgb", "p_rf"]], on=CELL_KEYS, suffixes=("_f", "_a"), validate="one_to_one")
            if len(m) != len(df) or len(m) != len(fm):
                raise SystemExit(f"{run}/{name}: las celdas no coinciden con las del modelo final")
            base = m[["dataset", "group_id"]].assign(y=m["l1"].to_numpy().astype(np.int8)).reset_index(drop=True)
            preds = {"final": ((m["p_lgb_f"] >= 0.5) | (m["p_rf_f"] >= 0.5)).to_numpy(),
                     "ablacion": ((m["p_lgb_a"] >= 0.5) | (m["p_rf_a"] >= 0.5)).to_numpy()}
            b["diferencia_vs_final_por_vector"] = paired_diff(base, preds, "final", nb, mod.boot_seed)["ablacion"]
            r["conjuntos"][name] = b
            dm = b["l1"]["or_tesis"]["por_vector"]["domain_macro"]
            log(f"  L1 OR por vector: F1 {dm['f1_macro']:.4f}  FPR {dm['fpr']:.4f}  FNR {dm['fnr']:.4f}")
        res["corridas"][run] = r
    guard.safe_write_text(ADIR / "resultados.json", json.dumps(res, indent=1, ensure_ascii=False, default=float))
    guard.safe_write_text(ADIR / "resultados.md", markdown_ablaciones(res, final))
    log(f"resultados en {ADIR}/resultados.md")


def markdown_ablaciones(res: dict, final: dict) -> str:
    modelos = {"final (v4-c)": final["conjuntos"]}
    modelos.update({k.replace("final_v4c_", "").replace("_20261130", ""): v["conjuntos"] for k, v in res["corridas"].items()})
    diffs = {k.replace("final_v4c_", "").replace("_20261130", ""): v["conjuntos"] for k, v in res["corridas"].items()}
    L = ["# Ablaciones en la validación externa (análisis exploratorio declarado)", "",
         f"Generado: {res['generado']}. Reglas declaradas el {res['reglas']['declarado']} antes de evaluar "
         f"(`ablaciones_reglas.json`, SHA-256 `{res['reglas_sha256'][:16]}…`): se evalúan las dos ablaciones, "
         "se reportan salga lo que salga, el modelo final no cambia y esto no es un remedio validado.", "",
         "## L1, regla OR", "",
         "| Conjunto | Modelo | F1 por vector [IC] | FPR por vector [IC] | FNR por vector [IC] | F1 / FPR / FNR por filas | ΔF1, ΔFPR, ΔFNR vs final (por vector, IC 95 %) |",
         "|---|---|---|---|---|---|---|"]
    for name in [k for k in SETS if k != "test"]:
        for mn, sets in modelos.items():
            v = sets[name]["l1"]["or_tesis"]["por_vector"]["domain_macro"]
            f = sets[name]["l1"]["or_tesis"]["por_filas"]["domain_macro"]
            d = diffs.get(mn, {}).get(name, {}).get("diferencia_vs_final_por_vector")
            dd = "—" if d is None else ", ".join(f"{d[k]['media']:+.3f} [{d[k]['ci95'][0]:+.3f}; {d[k]['ci95'][1]:+.3f}]"
                                              for k in ("f1_macro", "fpr", "fnr"))
            L.append(f"| {name} | {mn} | {_f(v['f1_macro'])}{_ci(v, 'f1_macro')} | {_f(v['fpr'])}{_ci(v, 'fpr')} | "
                     f"{_f(v['fnr'])}{_ci(v, 'fnr')} | {_f(f['f1_macro'])} / {_f(f['fpr'])} / {_f(f['fnr'])} | {dd} |")
    L += ["", "## L2 familia (F1-macro por vector sobre maliciosos verdaderos; rechazo)", "",
          "| Conjunto | Modelo | F1-macro | Rechazo |", "|---|---|---|---|"]
    for name in [k for k in SETS if k != "test"]:
        for mn, sets in modelos.items():
            l2 = sets[name]["l2_familia"]
            L.append(f"| {name} | {mn} | {_f(l2['por_vector']['domain_macro']['f1_macro'])} | "
                     f"{100 * l2['rechazo']['por_vector']['fraccion_rechazada']:.1f} % |")
    L += ["", "## Edge-IIoTset por PCAP: detección (ataque) o FPR (normal), por filas", "",
          "| PCAP | Tipo | " + " | ".join(modelos) + " |", "|---|---|" + "---|" * len(modelos)]
    for f, r0 in modelos["final (v4-c)"]["Edge-IIoTset"]["por_pcap"].items():
        k = "deteccion" if r0["tipo"] == "ataque" else "fpr"
        L.append(f"| {f} | {r0['tipo']} | " + " | ".join(_f(s["Edge-IIoTset"]["por_pcap"][f][k]["por_filas"]) for s in modelos.values()) + " |")
    L += ["", "## CIC-ToN-IoT (corregidas): alerta L1 por clase publicada, por filas", "",
          "| Clase | " + " | ".join(modelos) + " |", "|---|" + "---|" * len(modelos)]
    for c in modelos["final (v4-c)"]["CIC-ToN-IoT_corregidas"]["por_clase_publicada"]:
        L.append(f"| {c} | " + " | ".join(_f(s["CIC-ToN-IoT_corregidas"]["por_clase_publicada"][c]["alerta_por_filas"]) for s in modelos.values()) + " |")
    return "\n".join(L) + "\n"


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="evaluacion_final", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verificar", help="paso 0: reproducir la validación").set_defaults(fn=cmd_verificar)
    sub.add_parser("predecir", help="pasos 1-3: abrir el test y predecir una vez").set_defaults(fn=cmd_predecir)
    sub.add_parser("ablaciones", help="análisis exploratorio declarado: ablaciones en la validación externa"
                   ).set_defaults(fn=cmd_ablaciones)
    m = sub.add_parser("metricas", help="pasos 4-5: métricas desde las predicciones guardadas")
    m.add_argument("--n-boot", type=int, default=None)
    m.set_defaults(fn=cmd_metricas)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

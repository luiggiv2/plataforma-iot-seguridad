"""
Genera `equivalencia_v4c.parquet`: flujos crudos del extractor v4 con las
predicciones de referencia de la ruta de entrenamiento.

Se ejecuta con el entorno de ENTRENAMIENTO (el `.venv` de la raíz, que tiene
duckdb y el paquete training_v4), no con el del backend:

    cd Datasets_IoT
    ../.venv/bin/python ../backend/tests/fixtures/generar_fixture_v4c.py

Referencia, paso a paso:
1. Filas crudas del extractor v4 (cicflow_base_v3) de CICIoT2023, IoT-23 y
   GothAM; solo las 68 columnas de características, sin IP ni puertos.
2. Conversión con el mismo SQL de la caché de entrenamiento
   (`cache_v3.build_select`): Protocol a SMALLINT o -1; el resto a FLOAT, y lo
   no finito a NULL.
3. `lgbdata.to_matrix` (derivadas en float32) y `evaluacion_final.Modelos`
   (verifica el SHA-256 contra la configuración operativa), más el Isolation
   Forest sobre la matriz preprocesada.
Se añaden filas sintéticas límite (valores ausentes, infinitos y un Protocol
fuera de rango) para probar la conversión.
"""

from __future__ import annotations

import glob
import sys
from pathlib import Path

import duckdb
import joblib
import numpy as np
import pandas as pd
import pyarrow as pa

sys.path.insert(0, ".")
from training_v4 import evaluacion_final as EF  # noqa: E402
from training_v4 import lgbdata, schema  # noqa: E402

OUT = Path(__file__).resolve().parent / "equivalencia_v4c.parquet"
SEED = 20261211
POR_ARCHIVO = 40


def main() -> None:
    mod = EF.Modelos()
    stored = list(mod.contract.stored_features)
    # el backend lee las medianas de preprocessor.json: deben ser idénticas a las del pickle
    import json
    pj = json.loads((EF.MDIR / "preprocessor.json").read_text())
    med = np.array([pj["medians"][f] for f in mod.pre.features], dtype=np.float32)
    if not np.array_equal(med, mod.pre.medians_) or pj["final_features"] != mod.pre.features:
        raise SystemExit("preprocessor.json no coincide con preprocessor.joblib")
    print("preprocessor.json == preprocessor.joblib (76 medianas idénticas)")
    rng = np.random.default_rng(SEED)
    files = (sorted(glob.glob("cache_v4/extract_v3/CICIoT2023/*/*.parquet"))[:12]
             + sorted(glob.glob("cache_v4/extract_v3/IoT-23/*/*.parquet"))[:3]
             + sorted(glob.glob("cache_v4/Validacion_externa/GothAM/extract_v3/*.parquet")))
    con = duckdb.connect()
    partes = []
    for f in files:
        n = con.execute(f"SELECT count(*) FROM read_parquet('{f}')").fetchone()[0]
        filas = np.sort(rng.choice(n, size=min(POR_ARCHIVO, n), replace=False))
        cols = ", ".join(f'"{c}"' for c in stored)
        lista = ", ".join(map(str, filas.tolist()))
        df = con.execute(f"SELECT {cols} FROM read_parquet('{f}', file_row_number=true) "
                         f"WHERE file_row_number IN ({lista})").df()
        df.insert(0, "origen", Path(f).parent.name if "IoT-23" in f or "CICIoT" in f else "GothAM")
        partes.append(df)
    crudo = pd.concat(partes, ignore_index=True)
    for c in stored:                     # como llegan por JSON: números de 64 bits
        crudo[c] = crudo[c].astype("float64")

    # filas límite
    lim = crudo.iloc[:4].copy()
    lim["origen"] = "sintetica_limite"
    lim.iloc[0, lim.columns.get_loc("Flow Byts/s")] = np.nan
    lim.iloc[1, lim.columns.get_loc("Flow IAT Std")] = np.inf
    lim.iloc[2, lim.columns.get_loc("Protocol")] = 300.0
    lim.iloc[3, lim.columns.get_loc("Protocol")] = np.nan
    crudo = pd.concat([crudo, lim], ignore_index=True)

    # 2. el SQL de la caché sobre esas filas
    con.register("crudo", crudo)
    feats = []
    for c in stored:
        q = schema._q(c)
        if c in mod.contract.categorical:
            feats.append(f"COALESCE(TRY_CAST(x.{q} AS SMALLINT), {schema.PROTOCOL_SENTINEL})::SMALLINT AS {q}")
        else:
            feats.append(f"CAST(CASE WHEN isfinite(CAST(x.{q} AS DOUBLE)) THEN x.{q} END AS FLOAT) AS {q}")
    tabla = con.execute(f"SELECT {', '.join(feats)} FROM crudo x").arrow()
    if isinstance(tabla, pa.RecordBatchReader):
        tabla = tabla.read_all()

    # 3. ruta de entrenamiento
    X = lgbdata.to_matrix(tabla, mod.contract)
    pr = mod.predict(X)
    iforest = joblib.load(EF.MDIR / "l1_iforest.joblib")
    Xt = mod.pre.transform(X)
    out = crudo.copy()
    out["ref_p_rf"] = pr["p_rf"]
    out["ref_p_lgb"] = pr["p_lgb"]
    out["ref_l2_pred"] = pr["l2_pred"].astype(np.int16)
    out["ref_l2_pmax"] = pr["l2_pmax"]
    out["ref_if_anomaly"] = iforest.predict(Xt) == -1
    out["ref_if_score"] = iforest.score_samples(Xt)
    out["ref_is_malicious"] = (pr["p_rf"] >= 0.5) | (pr["p_lgb"] >= 0.5)
    out["ref_rechazo"] = pr["l2_pmax"] < mod.tau
    out.to_parquet(OUT, index=False)
    print(f"{OUT.name}: {len(out)} flujos, {int(out.ref_is_malicious.sum())} maliciosos, "
          f"{int(out.ref_rechazo[out.ref_is_malicious].sum())} rechazos L2; orígenes {out.origen.nunique()}")
    cerca = np.minimum(np.abs(out.ref_p_rf - 0.5), np.abs(out.ref_p_lgb - 0.5)).min()
    print(f"distancia mínima de una probabilidad al umbral 0,5: {cerca:.2e}")


if __name__ == "__main__":
    main()

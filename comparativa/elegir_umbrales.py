#!/usr/bin/env python3
"""Prueba otros umbrales de lote (porcentaje y ventana) con datos de validación.

    python elegir_umbrales.py preparar SALIDA.parquet FLUJOS.parquet... [--grupos groups.parquet]
    python elegir_umbrales.py medir SALIDA.parquet

«preparar» necesita duckdb; «medir», el entorno del backend. Con --grupos usa solo la
partición de validación. En las inundaciones guarda como mucho 40 conexiones por aparato
cada 5 s y les da peso, para que los porcentajes no cambien de forma apreciable.
"""
import argparse
import itertools
import sys
from pathlib import Path

VENTANAS, PORCENTAJES, ACTUAL = (30, 60, 120), (50, 60, 75, 90), (30, 50)
CLAVE = ["group_id", "disp"]


def preparar(a) -> None:
    import duckdb
    c = duckdb.connect()
    c.execute("SET memory_limit='6GB'")
    c.execute(f"SET temp_directory='{a.salida}.tmp'")
    filtro = ""
    if a.grupos:
        c.execute(f"CREATE TABLE g AS SELECT DISTINCT group_id FROM '{a.grupos}' WHERE partition='validation'")
        filtro = "SEMI JOIN g USING (group_id)"
    # El aparato es el extremo de la red local; si lo son los dos, el destino (la víctima).
    c.execute(f"""COPY (
        WITH a AS (SELECT r.*, CASE
                WHEN starts_with(dst_ip,'192.168.') AND NOT ends_with(dst_ip,'.255') AND NOT ends_with(dst_ip,'.1') THEN dst_ip
                WHEN regexp_matches(src_ip,'^(192\\.168\\.|10\\.|172\\.1|fe80)') THEN src_ip ELSE dst_ip END AS disp
            FROM read_parquet({a.flujos}, union_by_name=true) r {filtro}),
        b AS (SELECT *, count(*) OVER (PARTITION BY group_id,disp,time_bucket(INTERVAL 5 SECOND,ts)) AS n_tramo,
                row_number() OVER (PARTITION BY group_id,disp,time_bucket(INTERVAL 5 SECOND,ts)
                                   ORDER BY hash(src_port,dst_port,ts)) AS k FROM a)
        SELECT * EXCLUDE (k), n_tramo::DOUBLE/least(n_tramo,40) AS peso FROM b WHERE k<=40
    ) TO '{a.salida}' (FORMAT parquet)""")


def medir(a) -> None:
    import numpy as np
    import pandas as pd
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
    from app.config import settings
    from app.ml.predictor_v4 import PredictorV4
    from app.services.feature_contract_v4 import derived_from_matrix

    d, modelo = pd.read_parquet(a.salida), PredictorV4(settings.ml_models_path)
    malo = []
    for i in range(0, len(d), 100_000):
        x = d[list(modelo.spec.stored)].iloc[i:i + 100_000].to_numpy(np.float64).astype(np.float32)
        malo.append(modelo.predict(np.hstack([x, derived_from_matrix(x, modelo.spec.stored)]))["is_malicious"])
    d["mal"] = np.concatenate(malo) * d.peso
    d["ts"], d["l1"] = pd.to_datetime(d.ts), d.l1.astype(int)
    d = d[d.ts.notna()]
    # Bloques de 5 minutos dentro de cada archivo cuando el bloque original es toda la captura.
    if a.bloques:
        d["group_id"] = d.source_file.astype(str) + "|" + d.ts.dt.floor("5min").astype(str)
    d["s"] = (d.ts - d.groupby("group_id").ts.transform("min")).dt.total_seconds()
    d["ataque"] = d.groupby(CLAVE).l1.transform("max")

    normal = d[d.ataque == 0]
    horas = normal.assign(m=normal.s // 60).drop_duplicates(CLAVE + ["m"]).groupby("group_id").size() / 60
    f = d[(d.l1 == 1) & ~d.l2_family.fillna("__").str.startswith("__")]
    familia = f.groupby(CLAVE).l2_family.agg(lambda x: x.mode()[0])
    res = {}
    for v, p in itertools.product(VENTANAS, PORCENTAJES):
        g = d.assign(v=d.s // v).groupby(CLAVE + ["v"]).agg(m=("mal", "sum"), t=("peso", "sum"), a=("ataque", "max")).reset_index()
        g["alerta"] = 100 * g.m / g.t >= p
        falsas = g[(g.a == 0) & g.alerta]
        res[v, p] = (falsas.groupby("group_id").size().reindex(horas.index, fill_value=0),
                     g.groupby(CLAVE).alerta.max().reindex(familia.index), len(falsas.drop_duplicates(CLAVE)))
    base, det0, _ = res[ACTUAL]
    r = np.random.default_rng(20261222).integers(0, len(horas), (4000, len(horas)))
    h = horas.to_numpy()[r].sum(1)
    print(f"{horas.sum():.0f} horas de aparato sin ataque, {len(familia)} episodios de ataque")
    for (v, p), (n, det, afectados) in res.items():
        dif = (n - base).to_numpy()[r].sum(1) / h
        porfam, porfam0 = det.groupby(familia).mean(), det0.groupby(familia).mean()
        print(f"{v:4} s {p:3} %  falsas/h {n.sum() / horas.sum():6.2f}  dif. IC 95 % [{np.percentile(dif, 2.5):.2f}; "
              f"{np.percentile(dif, 97.5):.2f}]  aparatos-bloque con falsa {afectados:4}  detección media {porfam.mean():.3f}  "
              f"peor familia {(porfam - porfam0).min():+.3f}  episodios {int(det.sum())}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("orden", choices=("preparar", "medir"))
    p.add_argument("salida")
    p.add_argument("flujos", nargs="*")
    p.add_argument("--grupos")
    p.add_argument("--bloques", action="store_true", help="dividir cada archivo en bloques de 5 minutos")
    a = p.parse_args()
    preparar(a) if a.orden == "preparar" else medir(a)


if __name__ == "__main__":
    main()

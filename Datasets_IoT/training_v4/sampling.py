"""
Muestreo determinista por cuotas y deduplicación con conteo.

1. Capacidad por celda leída de todo `cache_v4/uniq` (todos los archivos de la partición).
2. `quotas.allocate` reparte el presupuesto.
3. Dentro de cada celda se toman los `quota` vectores con menor `hash(feat_hash, semilla)`:
   misma semilla, misma muestra, sea cual sea el orden de los archivos en disco.
4. En train, el mismo vector visto en varios grupos se guarda UNA vez y sus conteos se
   suman. En validation se conserva una fila por (grupo, vector) para el bootstrap por grupo.
5. Cada vector lleva su conteo `n_rows` y tres pesos:
     w_base  función del conteo: "one" (1), "log1p", "cap" (min(n, tope)) o "count" (n)
     w_l1    w_base reescalado para que benigno y malicioso pesen lo mismo dentro de cada
             fuente y cada fuente pese lo mismo
     w_l2    w_base reescalado para que cada familia pese lo mismo y, dentro de la familia,
             cada fuente pese lo mismo

El test no se puede muestrear: `splits.partition_groups` se niega.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import cache, guard, labels, quotas, schema, splits, taxonomy, uniq

WEIGHT_MODES = ("one", "log1p", "cap", "count")


def base_weight(n: np.ndarray, mode: str = "log1p", cap: float = 100.0) -> np.ndarray:
    n = np.asarray(n, dtype=np.float64)
    if mode == "one":
        return np.ones_like(n)
    if mode == "log1p":
        return np.log1p(n)
    if mode == "cap":
        return np.minimum(n, cap)
    if mode == "count":
        return n
    raise ValueError(f"Modo de peso desconocido: {mode!r}; use uno de {WEIGHT_MODES}")


def balance_factors(masses: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    """
    `masses`: una fila por hoja (combinación de `keys`) con `mass` (suma de w_base) y `n`.
    Devuelve el factor por hoja tal que: los valores de keys[0] pesan lo mismo entre sí;
    dentro de cada uno, los de keys[1] pesan lo mismo; etc. La media final de pesos es 1.
    """
    m = masses.copy()
    target = pd.Series(1.0, index=m.index)
    for i, k in enumerate(keys):
        parent = keys[:i]
        n_sib = m.groupby(parent)[k].transform("nunique") if parent else pd.Series(m[k].nunique(), index=m.index)
        target = target / n_sib
    m["factor"] = target * m["n"].sum() / m["mass"]
    return m


def balance_weights(base: np.ndarray, *keys: np.ndarray) -> np.ndarray:
    """Versión vectorial de `balance_factors` (misma semántica), para pruebas y usos pequeños."""
    names = [f"k{i}" for i in range(len(keys))]
    df = pd.DataFrame(dict(zip(names, keys)))
    df["w"] = np.asarray(base, dtype=np.float64)
    masses = df.groupby(names, as_index=False).agg(mass=("w", "sum"), n=("w", "size"))
    f = balance_factors(masses, names)
    return (df.merge(f[names + ["factor"]], on=names, how="left")["factor"].to_numpy() * df["w"].to_numpy()).astype(np.float32)


_W_SQL = {"one": "1.0", "log1p": "ln(1.0 + n_rows)", "cap": "least(n_rows, {cap})", "count": "n_rows"}


def cell_capacity(con, usrc: str, groups: list[str], include_not_observable: bool,
                  quarantine: list[dict] | None = None) -> pd.DataFrame:
    """
    Capacidad por celda. `quarantine`: celdas (group_id, l1) que se dejan fuera por una
    razón declarada (p. ej. etiquetas de origen dudosas). No se reetiqueta nada.
    """
    con.execute("CREATE OR REPLACE TEMP TABLE part_groups(group_id VARCHAR)")
    con.execute("INSERT INTO part_groups SELECT unnest(?)", [groups])
    excl = "" if include_not_observable else f"AND l2_family <> '{taxonomy.NOT_OBSERVABLE}'"
    for qz in quarantine or []:
        gid = str(qz["group_id"]).replace("'", "''")
        excl += f" AND NOT (u.group_id = '{gid}' AND l1 = {int(qz['l1'])})"
    return con.execute(f"""
        SELECT dataset, group_id, l1, l2_family, l2_fine, count(*) AS capacity, sum(n_rows) AS n_rows,
               count(DISTINCT source_file) AS n_files
        FROM {usrc} u SEMI JOIN part_groups g ON u.group_id = g.group_id
        WHERE l1 >= 0 {excl} GROUP BY ALL ORDER BY ALL""").fetchdf()


def draw(con, usrc: str, cells: pd.DataFrame, out_path: Path, contract: schema.Contract, *,
         seed: int, collapse_groups: bool, weight_mode: str, weight_cap: float,
         train_hashes_src: str | None = None) -> dict:
    """Materializa la muestra de una partición en un Parquet ordenado por prioridad (orden aleatorio estable)."""
    out_path = guard.assert_writable(out_path)
    q = cells.loc[cells.quota > 0, list(quotas.CELL_KEYS) + ["quota", "capacity"]]
    con.register("quota_df", q)
    con.execute("CREATE OR REPLACE TEMP TABLE quota_t AS SELECT * FROM quota_df")
    con.unregister("quota_df")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE sel AS
        SELECT u.dataset, u.group_id, u.l1, u.l2_family, u.l2_fine, u.feat_hash, u.n_rows, u.source_file
        FROM (SELECT dataset, group_id, l1, l2_family, l2_fine, feat_hash, n_rows, source_file FROM {usrc}) u
        JOIN quota_t q USING (dataset, group_id, l1, l2_family, l2_fine)
        QUALIFY q.quota >= q.capacity OR row_number() OVER (
            PARTITION BY u.dataset, u.group_id, u.l1, u.l2_family, u.l2_fine
            ORDER BY hash(u.feat_hash, {int(seed)}), u.feat_hash) <= q.quota""")
    n_sel, n_files = con.execute("SELECT count(*), count(DISTINCT dataset || '/' || source_file) FROM sel").fetchone()
    files = [r[0] for r in con.execute("SELECT DISTINCT dataset || '/' || source_file FROM sel ORDER BY 1").fetchall()]
    if weight_mode not in _W_SQL:
        raise ValueError(f"Modo de peso desconocido: {weight_mode!r}; use uno de {WEIGHT_MODES}")
    wexpr = _W_SQL[weight_mode].format(cap=float(weight_cap))
    extra = "" if collapse_groups else ", group_id"
    con.execute(f"""CREATE OR REPLACE TEMP TABLE agg AS
        SELECT *, CAST({wexpr} AS DOUBLE) AS w_base FROM (
          SELECT dataset, l1, l2_family, l2_fine, feat_hash {extra}, min(group_id) AS rep_group,
                 count(DISTINCT group_id)::INT AS n_groups, sum(n_rows)::BIGINT AS n_rows
          FROM sel GROUP BY dataset, l1, l2_family, l2_fine, feat_hash {extra})""")
    sent = ", ".join(f"'{x}'" for x in taxonomy.SENTINELS)
    m1 = con.execute("SELECT dataset, l1, sum(w_base) AS mass, count(*) AS n FROM agg GROUP BY ALL").fetchdf()
    m2 = con.execute(f"""SELECT l2_family, dataset, sum(w_base) AS mass, count(*) AS n FROM agg
                         WHERE l1 = 1 AND l2_family NOT IN ({sent}) GROUP BY ALL""").fetchdf()
    f1 = balance_factors(m1, ["dataset", "l1"])
    f2 = balance_factors(m2, ["l2_family", "dataset"]) if len(m2) else m2.assign(factor=[])
    con.register("f1_df", f1[["dataset", "l1", "factor"]])
    con.register("f2_df", f2[["l2_family", "dataset", "factor"]])
    seen = ""
    if train_hashes_src is not None:
        seen = f"(a.feat_hash IN (SELECT feat_hash FROM {train_hashes_src})) AS seen_in_train,"
    con.execute(f"""COPY (
        SELECT a.dataset, a.rep_group AS group_id, a.l1, a.l2_family, a.l2_fine, a.feat_hash,
               a.n_rows, a.n_groups, {seen}
               CAST(a.w_base AS FLOAT) AS w_base, CAST(a.w_base * f1.factor AS FLOAT) AS w_l1,
               CAST(COALESCE(a.w_base * f2.factor, 0) AS FLOAT) AS w_l2,
               {", ".join('u."' + c + '"' for c in contract.stored_features)}
        FROM agg a
        JOIN {usrc} u ON u.group_id = a.rep_group AND u.feat_hash = a.feat_hash AND u.l1 = a.l1
                     AND u.l2_family = a.l2_family AND u.l2_fine = a.l2_fine
        LEFT JOIN f1_df f1 ON f1.dataset = a.dataset AND f1.l1 = a.l1
        LEFT JOIN f2_df f2 ON f2.dataset = a.dataset AND f2.l2_family = a.l2_family AND a.l1 = 1
        ORDER BY hash(a.feat_hash, {int(seed) + 1}), a.feat_hash, a.rep_group, a.l1, a.l2_fine
    ) TO '{cache._sq(str(out_path))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 65536)""")
    con.unregister("f1_df")
    con.unregister("f2_df")
    comp = con.execute(f"""SELECT dataset, l1, l2_family, count(*) AS n, sum(n_rows) AS n_rows,
        sum(w_l1) AS mass_l1, sum(w_l2) AS mass_l2 FROM read_parquet('{cache._sq(str(out_path))}')
        GROUP BY ALL ORDER BY ALL""").fetchdf()
    return {"path": str(out_path), "n_selected_cells": int(n_sel), "n_vectors": int(comp.n.sum()),
            "n_rows_represented": int(comp.n_rows.sum()), "n_source_files": int(n_files), "source_files": files,
            "composition": comp.round(2).to_dict("records")}


def run(cfg: dict, cache_root: Path, output_root: Path, run_dir: Path, *, threads: int = 6,
        memory_limit: str = "4GB", log=print, partitions=("train", "validation")) -> dict:
    """Muestrea train y validation según `cfg["sampling"]` y `cfg["sources"]`. Nunca toca test."""
    s = cfg["sampling"]
    contract = schema.get_contract(cfg.get("contract", schema.DEFAULT_CONTRACT))
    datasets = cfg["sources"]
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    # Etiquetas de IoT-23 (original | connlog | corrected): mismos grupos, otra tabla de únicos.
    usrc, labels_report = labels.prepare(cfg, cache_root, con, contract, log)
    sample_dir = guard.safe_mkdir(Path(run_dir) / "sample")
    report: dict = {"seed": s["seed"], "sources": datasets, "split_id": cfg.get("split_id", splits.SPLIT_ID),
                    "config": s, "partitions": {}}
    if labels_report is not None:
        report["iot23_labels"] = labels_report
    t0 = time.time()
    train_groups = None
    for part in partitions:
        groups = splits.partition_groups(output_root, part, cfg.get("split_id", splits.SPLIT_ID))
        if part == "train":
            train_groups = groups
        cells = cell_capacity(con, usrc, groups, s.get("include_not_observable", False), s.get("quarantine"))
        budget = s.get(f"{part}_budget")
        cells = quotas.allocate(
            cells.rename(columns={"capacity": "capacity"}), budget,
            benign_fraction=s.get("benign_fraction", 0.5),
            max_imbalance_ratio=s.get("max_imbalance_ratio", 4.0),
            redistribute_across_datasets=s.get("redistribute_across_datasets", False))
        train_src = None
        if part != "train":
            tg = train_groups or splits.partition_groups(output_root, "train", cfg.get("split_id", splits.SPLIT_ID))
            con.execute("CREATE OR REPLACE TEMP TABLE train_groups(group_id VARCHAR)")
            con.execute("INSERT INTO train_groups SELECT unnest(?)", [tg])
            con.execute(f"""CREATE OR REPLACE TEMP TABLE train_hashes AS
                SELECT DISTINCT feat_hash FROM {usrc} u SEMI JOIN train_groups g ON u.group_id = g.group_id""")
            train_src = "train_hashes"
        res = draw(con, usrc, cells, sample_dir / f"{part}.parquet", contract, seed=int(s["seed"]),
                   collapse_groups=(part == "train"), weight_mode=s.get("count_weight", "log1p"),
                   weight_cap=float(s.get("count_cap", 100)), train_hashes_src=train_src)
        res["quotas"] = quotas.summarize(cells)
        res["n_files_in_partition"] = int(con.execute(
            f"SELECT count(DISTINCT dataset || '/' || source_file) FROM {usrc} u SEMI JOIN part_groups g ON u.group_id = g.group_id").fetchone()[0])
        cells.to_parquet(guard.assert_writable(sample_dir / f"{part}_cells.parquet"), index=False)
        report["partitions"][part] = res
        log(f"muestra {part}: {res['n_vectors']:,} vectores que representan {res['n_rows_represented']:,} filas, "
            f"{res['n_source_files']}/{res['n_files_in_partition']} archivos ({time.time() - t0:.0f} s, RSS {guard.rss_gib():.2f} GiB)")
    report["seconds"] = round(time.time() - t0, 1)
    guard.safe_write_text(sample_dir / "sampling_report.json", json.dumps(report, indent=1, ensure_ascii=False, default=str))
    return report

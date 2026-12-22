"""
Almacén de vectores únicos con conteo (deduplicación con conteo).

Por cada Parquet de filas se escribe otro con UNA fila por
(group_id, l1, l2_family, l2_fine, feat_hash) y dos conteos:

  n_rows  cuántas filas del CSV tienen ese vector en esa celda
  n_obs   cuántas observaciones distintas (obs_hash) hay detrás

Como un `group_id` nunca abarca dos archivos (lleva el nombre del archivo, o la fuente
es un único CSV), agregar por archivo equivale a agregar por celda. Así toda fila de
los 123 CSV queda representada con su peso sin pagar su RAM: evaluar sobre los únicos
ponderados por `n_rows` da exactamente lo mismo que evaluar fila a fila.

Las filas con `Label` inválida (l1 = -1) no entran.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pyarrow as pa

from . import cache, guard, schema

UNIQ_DIR = "uniq"
KEY_COLUMNS = ("dataset", "source_file", "group_id", "capture_id", "l1", "l2_family", "l2_fine", "feat_hash")


def expected_arrow_schema(contract: schema.Contract) -> pa.Schema:
    fields = [pa.field("dataset", pa.string()), pa.field("source_file", pa.string()),
              pa.field("group_id", pa.string()), pa.field("capture_id", pa.string()),
              pa.field("l1", pa.int8()), pa.field("l2_family", pa.string()),
              pa.field("l2_fine", pa.string()), pa.field("feat_hash", pa.uint64()),
              pa.field("n_rows", pa.int64()), pa.field("n_obs", pa.int64())]
    for c in contract.stored_features:
        fields.append(pa.field(c, pa.int16() if c in contract.categorical else pa.float32()))
    return pa.schema(fields)


def build_one(con, rows_parquet: Path, out: Path, contract: schema.Contract) -> dict:
    out = guard.assert_writable(out)
    tmp = guard.assert_writable(out.with_name("." + out.stem + ".tmp.parquet"))
    feats = ", ".join(f'any_value("{c}") AS "{c}"' for c in contract.stored_features)
    # La huella se recalcula con las características del contrato: con las de la caché de filas da
    # lo mismo (comprobado), y un contrato con menos columnas funde los vectores que solo se
    # diferenciaban en las columnas quitadas.
    fh = "hash(" + ", ".join(f'"{c}"' for c in contract.stored_features) + ")"
    t0 = time.time()
    con.execute(f"""COPY (
        SELECT dataset, source_file, group_id, any_value(capture_id) AS capture_id,
               l1, l2_family, l2_fine, fh AS feat_hash,
               count(*)::BIGINT AS n_rows, count(DISTINCT obs_hash)::BIGINT AS n_obs, {feats}
        FROM (SELECT *, {fh} AS fh FROM '{cache._sq(str(rows_parquet))}' WHERE l1 >= 0)
        GROUP BY dataset, source_file, group_id, l1, l2_family, l2_fine, fh
    ) TO '{cache._sq(str(tmp))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 65536)""")
    n, s, o = con.execute(f"SELECT count(*), sum(n_rows), sum(n_obs) FROM read_parquet('{cache._sq(str(tmp))}')").fetchone()
    os.replace(tmp, out)
    return {"file": out.stem, "n_unique_cells": int(n), "n_rows": int(s or 0), "n_obs": int(o or 0),
            "seconds": round(time.time() - t0, 1)}


def build_all(cache_root: Path, contract_name: str = schema.DEFAULT_CONTRACT, threads: int = 6,
              memory_limit: str = "4GB", log=print) -> list[dict]:
    contract = schema.get_contract(contract_name)
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    res = []
    files = sorted((Path(cache_root) / cache.ROWS_DIR).glob("*/[!.]*.parquet"))
    for i, rp in enumerate(files):
        out_dir = guard.safe_mkdir(Path(cache_root) / UNIQ_DIR / rp.parent.name)
        out = out_dir / rp.name
        meta = out_dir / (rp.stem + ".uniq.json")
        if out.exists() and meta.exists() and rp.stat().st_mtime <= meta.stat().st_mtime:
            res.append(json.loads(meta.read_text()))
            continue                                   # al día; si las filas son más nuevas, se rehace
        r = build_one(con, rp, out, contract)
        r["dataset"] = rp.parent.name
        guard.safe_write_text(meta, json.dumps(r))
        res.append(r)
        log(f"[uniq {i + 1}/{len(files)}] {rp.parent.name}/{rp.stem}: {r['n_rows']:,} filas -> "
            f"{r['n_unique_cells']:,} únicos por celda, {r['seconds']} s, RSS {guard.rss_gib():.2f} GiB")
    return res


def uniq_glob(cache_root: Path, datasets: list[str] | None = None) -> list[str]:
    root = Path(cache_root) / UNIQ_DIR
    ds = datasets or sorted(p.name for p in root.iterdir() if p.is_dir())
    return [str(root / d / "*.parquet") for d in ds]


def sql_source(cache_root: Path, datasets: list[str] | None = None) -> str:
    """Expresión FROM de DuckDB que une los Parquet de únicos (ya canónicos)."""
    lst = ", ".join("'" + cache._sq(g) + "'" for g in uniq_glob(cache_root, datasets))
    return f"read_parquet([{lst}])"

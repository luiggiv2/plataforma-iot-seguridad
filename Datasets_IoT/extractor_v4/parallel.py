"""Paralelismo dentro de un solo archivo (X10), solo para ``cicflow_base_v3``.

Cada proceso recorre el archivo entero pero solo decodifica y acumula los
paquetes cuyo par de IP cae en su particion (hash simetrico del par de IP, de
modo que los dos sentidos de un flujo y sus fragmentos van al mismo proceso).
No hay comunicacion entre procesos: cada uno escribe su parte y el padre las
concatena. El conjunto de flujos es el mismo que con un proceso; cambia el
orden de las filas.

Limite: la lectura no se reparte, asi que la ganancia esta acotada por la
fraccion del tiempo que se va en leer y en calcular la particion, y por el
desequilibrio entre pares de IP.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import shutil
import time

from .contract import MODE_V3, columns_for
from .sources import sha256_file
from .writers import write_json


def _worker(args):
    from .extractor import extract_file
    (pcap, parts_dir, cfg, formats, labeler, max_packets, capture_id, i, n) = args
    return extract_file(pcap, parts_dir, MODE_V3, cfg, formats, labeler, max_packets,
                        None, capture_id, f"shard_{i:02d}", 1, False, shard=(i, n))


def extract_file_parallel(pcap, out_dir, cfg, formats, labeler, max_packets,
                          capture_id, stem, workers, hash_input) -> dict:
    from .extractor import _base_meta, peak_rss_mb
    t0 = time.time()
    sha = sha256_file(pcap) if hash_input else None
    t_hash = time.time() - t0
    t1 = time.time()
    out_base = os.path.join(out_dir, stem)
    parts_dir = os.path.join(out_dir, f".{stem}.parts")
    os.makedirs(parts_dir, exist_ok=True)
    jobs = [(pcap, parts_dir, cfg, formats, labeler, max_packets, capture_id, i, workers)
            for i in range(workers)]
    ctx = mp.get_context("spawn")
    with ctx.Pool(workers) as pool:
        metas = pool.map(_worker, jobs)

    outputs = {}
    if "csv" in formats:
        dst = out_base + ".csv"
        with open(dst + ".partial", "wb") as out:
            for i, m in enumerate(metas):
                with open(m["outputs"]["csv"], "rb") as src:
                    header = src.readline()
                    if i == 0:
                        out.write(header)
                    shutil.copyfileobj(src, out, 1 << 20)
        os.replace(dst + ".partial", dst)
        outputs["csv"] = dst
    if "parquet" in formats:
        import pyarrow.parquet as pq
        dst = out_base + ".parquet"
        writer = None
        for m in metas:
            pf = pq.ParquetFile(m["outputs"]["parquet"])
            if writer is None:
                writer = pq.ParquetWriter(dst + ".partial", pf.schema_arrow, compression="zstd")
            for g in range(pf.num_row_groups):
                writer.write_table(pf.read_row_group(g))
            pf.close()
        writer.close()
        os.replace(dst + ".partial", dst)
        outputs["parquet"] = dst
    shutil.rmtree(parts_dir, ignore_errors=True)   # solo partes temporales propias

    el = time.time() - t1
    m0 = metas[0]
    drops: dict = {}
    reasons: dict = {}
    counters: dict = {}
    for m in metas:
        for k, v in m["packets"]["dropped"].items():
            drops[k] = drops.get(k, 0) + v
        for k, v in m["flows"]["close_reasons"].items():
            reasons[k] = reasons.get(k, 0) + v
        for k, v in m["flows"].items():
            if k not in ("emitted", "close_reasons", "note"):
                counters[k] = counters.get(k, 0) + v
    meta = _base_meta(pcap, MODE_V3, dict(cfg.to_dict(), contract_defaults=cfg.is_contract_default()),
                      labeler, max_packets, None, sha)
    meta["capture"] = m0["capture"]
    npk = m0["packets"]["read"]
    meta["packets"] = {"read": npk, "used": sum(m["packets"]["used"] for m in metas),
                       "dropped": dict(sorted(drops.items())), "dropped_total": sum(drops.values()),
                       "used_per_shard": [m["packets"]["used"] for m in metas]}
    meta["flows"] = {"emitted": sum(m["flows"]["emitted"] for m in metas),
                     "close_reasons": dict(sorted(reasons.items())), **counters}
    meta["outputs"] = {k: os.path.abspath(v) for k, v in outputs.items()}
    meta["performance"] = {"seconds_extract": round(el, 3), "seconds_hash": round(t_hash, 3),
                           "packets_per_s": round(npk / el, 1) if el > 0 else None,
                           "peak_rss_mb_parent": round(peak_rss_mb(), 1),
                           "peak_rss_mb_per_worker": [m["performance"]["peak_rss_mb"] for m in metas],
                           "workers": workers}
    side = out_base + ".meta.json"
    write_json(side, meta)
    meta["sidecar"] = os.path.abspath(side)
    return meta

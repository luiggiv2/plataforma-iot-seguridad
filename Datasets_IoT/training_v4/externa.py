"""Validación externa (Edge-IIoTset, CIC-ToN-IoT, GothAM, hogares): preparación de filas y únicos.

Los modelos de `final_v4c_20261130` se aplican tal cual (`configuracion_operativa.json`);
aquí solo se lleva cada dataset al mismo formato que el test: filas canónicas del contrato
`cicflow_v4b` y vectores únicos con conteo (`uniq`), una celda por (grupo, etiqueta, vector).

  Edge-IIoTset  extractor v4 + etiquetas de `label_edge_iiotset` -> `cache_v3.build_select`
                (unión por número de fila; grupo = PCAP + ventana de 5 min, como CICIoT2023).
  CIC-ToN-IoT   filas ya escritas por `externa_toniot` (variantes corregidas y publicadas).
  GothAM y Capturas_IoT_Real (capturas propias): como Edge, con las etiquetas de `label_gotham` y
                `label_hogares` (no publicado). Solo se preparan las filas: ningún modelo las lee aquí.

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.externa edge-rows [--force]
    ../.venv/bin/python -m training_v4.externa propias-rows [--force]
    ../.venv/bin/python -m training_v4.externa uniq [--datasets GothAM Capturas_IoT_Real]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from . import cache, cache_v3, guard, schema, uniq

BASE = Path(__file__).resolve().parents[1]
EXT_ROOT = BASE / "cache_v4" / "Validacion_externa"
ROOTS = {"Edge-IIoTset": EXT_ROOT / "Edge-IIoTset", "CIC-ToN-IoT": EXT_ROOT / "CIC-ToN-IoT",
         "GothAM": EXT_ROOT / "GothAM", "Capturas_IoT_Real": EXT_ROOT / "Capturas_IoT_Real"}
CONTRACT = "cicflow_v4b"
EDGE = cache_v3.EDGE
PROPIAS = (cache_v3.GOTHAM, cache_v3.HOGARES)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def edge_plan() -> list[dict]:
    root = ROOTS[EDGE]
    out = []
    for f in sorted((root / "extract_v3").glob("*/[!.]*.parquet")):
        lab = root / "labels" / f.parent.name / f.name
        if not lab.exists():
            raise SystemExit(f"falta la etiqueta de {f.parent.name}/{f.stem}: {lab}")
        out.append({"dataset": EDGE, "stem": f.stem, "capture": f.parent.name, "extract": str(f), "labels": str(lab)})
    if len(out) != 23:
        raise SystemExit(f"se esperaban 23 PCAP de Edge-IIoTset y hay {len(out)}")
    return out


def propias_plan() -> list[dict]:
    """Un elemento por captura propia con etiquetas (GothAM y hogares)."""
    out = []
    for ds in PROPIAS:
        root = ROOTS[ds]
        for f in sorted((root / "extract_v3").glob("[!.]*.parquet")):
            lab = root / "labels" / f.name
            if not lab.exists():
                if ds == cache_v3.HOGARES and not f.stem.startswith("capturareal"):
                    continue
                raise SystemExit(f"falta la etiqueta de {ds}/{f.stem}: {lab}")
            out.append({"dataset": ds, "stem": f.stem, "capture": ds, "extract": str(f), "labels": str(lab)})
    return out


def edge_one(con, e: dict, contract: schema.Contract, force: bool) -> dict:
    ds = e["dataset"]
    out_dir = guard.safe_mkdir(ROOTS[ds] / cache.ROWS_DIR / ds)
    out = guard.assert_writable(out_dir / f"{e['stem']}.parquet")
    stats_path = guard.assert_writable(out_dir / f"{e['stem']}.stats.json")
    if out.exists() and stats_path.exists() and not force and not cache_v3.is_stale(stats_path, e["labels"], e["extract"]):
        return json.loads(stats_path.read_text())
    t0 = time.time()
    meta = json.loads(Path(e["extract"]).with_suffix(".meta.json").read_text())
    origin = cache_v3.check_extract_meta(meta, e["extract"])
    sem = cache_v3.semantics_check(con, e["extract"])
    n_extract = int(meta["flows"]["emitted"])
    q = cache._sq(e["labels"])
    n_labels, n_kept = con.execute(f"SELECT count(*), count(label_corrected) FROM read_parquet('{q}')").fetchone()
    if n_labels != n_extract:
        raise SystemExit(f"{e['stem']}: {n_labels} etiquetas frente a {n_extract} flujos del extractor")
    sql = cache_v3.build_select(ds, e["extract"], e["labels"], e["stem"], e["capture"], contract)
    tmp, final = cache_v3._write(con, sql, out_dir, e["stem"], contract)
    stats = cache.file_stats(con, str(tmp), contract)
    if stats["n_rows"] != n_kept:
        tmp.unlink()
        raise SystemExit(f"{e['stem']}: la unión dio {stats['n_rows']} filas y hay {n_kept} etiquetas conservadas")
    stats.update({"dataset": ds, "source_file": e["stem"], "carpeta": e["capture"], "contract": contract.name,
                  "extractor_declared": schema.EXTRACTOR_V4, "extract_parquet": e["extract"],
                  "labels_parquet": e["labels"], "origin": origin, "semantics": sem,
                  "n_extract_flows": n_extract, "n_excluded_by_labels": n_extract - n_kept,
                  "truncated_tail_bytes": meta["capture"].get("truncated_tail_bytes", 0),
                  "parquet_size_bytes": tmp.stat().st_size, "seconds": round(time.time() - t0, 1)})
    os.replace(tmp, final)
    guard.safe_write_text(stats_path, json.dumps(stats, indent=1, ensure_ascii=False))
    return stats


def cmd_edge_rows(args) -> None:
    contract = schema.get_contract(CONTRACT)
    con = cache.connect(BASE / "cache_v4" / "tmp", args.threads, args.memory_limit)
    cache.register_taxonomy(con)
    tot = {"flujos": 0, "filas": 0, "unicos": 0}
    for e in edge_plan():
        s = edge_one(con, e, contract, args.force)
        tot["flujos"] += s["n_extract_flows"]
        tot["filas"] += s["n_rows"]
        tot["unicos"] += s["n_unique_feat"]
        log(f"{e['capture']}/{e['stem']}: {s['n_rows']:,} filas, {s['n_unique_feat']:,} vectores únicos, "
            f"{s['n_groups']} grupos ({s['seconds']} s)")
    log(f"Edge-IIoTset: {tot['flujos']:,} flujos -> {tot['filas']:,} filas etiquetadas")


def cmd_propias_rows(args) -> None:
    contract = schema.get_contract(CONTRACT)
    con = cache.connect(BASE / "cache_v4" / "tmp", args.threads, args.memory_limit)
    cache.register_taxonomy(con)
    for e in propias_plan():
        if not con.execute(f"SELECT count(label_corrected) FROM read_parquet('{cache._sq(e['labels'])}')").fetchone()[0]:
            log(f"{e['dataset']}/{e['stem']}: sin flujos conservados por las etiquetas; se omite")
            continue
        s = edge_one(con, e, contract, args.force)
        log(f"{e['dataset']}/{e['stem']}: {s['n_extract_flows']:,} flujos -> {s['n_rows']:,} filas, "
            f"{s['n_unique_feat']:,} vectores únicos ({s['seconds']} s)")


def cmd_uniq(args) -> None:
    for ds, root in ROOTS.items():
        if args.datasets and ds not in args.datasets:
            continue
        res = uniq.build_all(root, contract_name=CONTRACT, threads=args.threads,
                             memory_limit=args.memory_limit, log=log)
        log(f"{ds}: " + "; ".join(f"{r['dataset']}/{r['file']} {r['n_rows']:,} -> {r['n_unique_cells']:,}"
                                  for r in res if r["n_rows"] > 1_000_000 or ds == "CIC-ToN-IoT"))
        log(f"{ds}: {sum(r['n_rows'] for r in res):,} filas -> {sum(r['n_unique_cells'] for r in res):,} celdas únicas"
            + (" (ambas variantes)" if ds == "CIC-ToN-IoT" else ""))


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="externa", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("edge-rows", help="Edge-IIoTset: extractor + etiquetas -> filas canónicas")
    a.add_argument("--force", action="store_true")
    a.set_defaults(fn=cmd_edge_rows)
    r = sub.add_parser("propias-rows", help="GothAM y hogares: extractor + etiquetas -> filas canónicas")
    r.add_argument("--force", action="store_true")
    r.set_defaults(fn=cmd_propias_rows)
    u = sub.add_parser("uniq", help="vectores únicos con conteo de los datasets externos")
    u.add_argument("--datasets", nargs="*", choices=list(ROOTS))
    u.set_defaults(fn=cmd_uniq)
    for x in (a, r, u):
        x.add_argument("--memory-limit", default="6GB")
        x.add_argument("--threads", type=int, default=6)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

"""Puente entre la salida del extractor v4 (contrato cicflow_base_v3) e IoT-23.

Prepara la entrada que espera `relabel_iot23` a partir de los Parquet de
`cache_v4/extract_v3/IoT-23/<captura>/<pcap>.parquet`:

  rows     -> `cache_v4/rows_v3/IoT-23/<pcap>.parquet`: una fila por flujo con
              obs_hash, 5-tupla, Protocol, ts (inicio exacto en µs), Flow Duration
              y etiqueta previa '-' (los flujos nuevos no traen etiqueta).
  mapping  -> `cache_v4/connlog/mapping_v3.json`: cada PCAP con su captura, tomada
              de la carpeta (no de una heurística). Desfase de reloj 0: el extractor
              y Zeek leen el mismo PCAP.

`obs_hash` se define aquí (`OBS_HASH_SQL`) y es el que deben usar los pasos
siguientes para unir características y etiquetas.

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.iot23_v3 rows
    ../.venv/bin/python -m training_v4.relabel_iot23 relabel \
        --rows-dir cache_v4/rows_v3/IoT-23 --mapping cache_v4/connlog/mapping_v3.json \
        --out-dir cache_v4/relabel_iot23_v3 --ts-resolution 0.000001 --tolerance 1.0 \
        --rules R1 R2 H1
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path

import duckdb

from . import guard

BASE = Path(__file__).resolve().parents[1]
EXTRACT_DIR = BASE / "cache_v4" / "extract_v3" / "IoT-23"
ROWS_DIR = BASE / "cache_v4" / "rows_v3" / "IoT-23"
CONN_DIR = BASE / "cache_v4" / "connlog"
MAPPING = CONN_DIR / "mapping_v3.json"
TMP_DIR = BASE / "cache_v4" / "tmp"

def obs_hash_sql(dataset: str) -> str:
    """Identidad de un flujo v3 (cicflow_base_v3). Misma expresión en todos los pasos y datasets."""
    return (f'hash(\'{dataset}\', "Capture ID", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", '
            '"Protocol", "Flow Start Us", "Flow End Us")')


#: Identidad de un flujo v3 de IoT-23.
OBS_HASH_SQL = obs_hash_sql("IoT-23")

#: Captura del conn.log que cubre cada carpeta de IoT-23. El honeypot 7-1 solo trae
#: el conn.log de su primer arranque (Somfy-01); los días siguientes no tienen.
CONNLOG_CAPTURE = {"CTU-Honeypot-Capture-7-1": "Somfy-01"}

#: IP del host infectado cuando el nombre del PCAP no la lleva. 3-1: origina 151.566 de
#: las 151.567 conexiones Malicious de su conn.log (revisado a mano el 2026-11-24).
INFECTED_IP_OVERRIDE = {"2018-05-21_capture": "192.168.2.5"}

_IP_AT_END = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})$")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def connlog_capture(cap_dir: str) -> str:
    """Captura del conn.log que corresponde a una carpeta: la misma carpeta, salvo las
    excepciones declaradas en CONNLOG_CAPTURE. Si ese conn.log no existe, relabel_iot23 falla."""
    if cap_dir in CONNLOG_CAPTURE:
        return CONNLOG_CAPTURE[cap_dir]
    return cap_dir


def infected_ip(stem: str) -> str | None:
    if stem in INFECTED_IP_OVERRIDE:
        return INFECTED_IP_OVERRIDE[stem]
    m = _IP_AT_END.search(stem)
    return m.group(1) if m else None


def cmd_rows(args) -> None:
    ROWS_DIR.mkdir(parents=True, exist_ok=True)
    guard.assert_writable(str(MAPPING))
    con = duckdb.connect(":memory:")
    con.execute(f"SET memory_limit='{args.memory_limit}'")
    con.execute(f"SET temp_directory='{guard.safe_mkdir(TMP_DIR)}'")
    con.execute(f"SET threads={int(args.threads)}")
    sources = {}
    for pq in sorted(EXTRACT_DIR.glob("*/*.parquet")):
        cap_dir, stem = pq.parent.name, pq.stem
        meta = json.loads(pq.with_suffix(".meta.json").read_text())
        out = ROWS_DIR / f"{stem}.parquet"
        guard.assert_writable(str(out))
        if args.force or not out.exists():
            t0 = time.time()
            con.execute(f"""
                COPY (SELECT {OBS_HASH_SQL} AS obs_hash,
                             'IoT-23' AS dataset, '{stem}' AS source_file, "Capture ID" AS capture_id,
                             "Src IP" AS src_ip, "Src Port" AS src_port, "Dst IP" AS dst_ip, "Dst Port" AS dst_port,
                             "Protocol", make_timestamp("Flow Start Us") AS ts, "Flow Duration",
                             '-' AS label_raw, '-' AS detailed_raw
                      FROM read_parquet('{pq}'))
                TO '{out}.tmp' (FORMAT parquet, COMPRESSION zstd)""")
            Path(f"{out}.tmp").replace(out)
            log(f"rows {cap_dir}/{stem}: {meta['flows']['emitted']:,} flujos, {time.time() - t0:.1f} s")
        n, n_hash = con.execute(f"SELECT count(*), count(DISTINCT obs_hash) FROM '{out}'").fetchone()
        if n != meta["flows"]["emitted"]:
            raise SystemExit(f"{stem}: {n} filas en rows frente a {meta['flows']['emitted']} flujos del extractor")
        is_mal = cap_dir.startswith("CTU-IoT-Malware")
        sources[stem] = {
            "status": "confirmed", "reviewed": True, "relabel": True,
            "capture": connlog_capture(cap_dir), "capture_dir": cap_dir,
            "clock_offset_s": 0.0, "is_malware_capture": is_mal,
            "infected_ip": infected_ip(stem) if is_mal else None,
            "sample_match_rate": None, "n_flows": n, "obs_hash_unique": n == n_hash,
            "extract_sha256": meta["input"]["sha256"],
            "review_note": "mapeo por carpeta del PCAP (extractor v4); desfase 0 por leer el mismo PCAP que Zeek",
        }
        if n != n_hash:
            log(f"  AVISO {stem}: obs_hash no es único ({n - n_hash:,} repetidos)")
    tmp = MAPPING.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"version": "v3", "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                               "sources": sources}, indent=2, ensure_ascii=False))
    tmp.replace(MAPPING)
    log(f"mapping_v3: {len(sources)} PCAP -> {MAPPING}")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="iot23_v3", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rows", help="entrada del reetiquetador desde la salida del extractor v4")
    r.add_argument("--force", action="store_true")
    r.add_argument("--memory-limit", default="6GB")
    r.add_argument("--threads", type=int, default=6)
    r.set_defaults(fn=cmd_rows)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()

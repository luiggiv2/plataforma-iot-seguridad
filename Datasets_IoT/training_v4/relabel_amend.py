"""
Enmienda de las etiquetas de IoT-23 (`iot23_enmienda@1.0.0`, 2026-11-30).

Parte de la salida del reetiquetado (`cache_v4/relabel_iot23_v3/<pcap>.parquet`), que ya trae el
`zeek_uid` de cada flujo, y lee del conn.log en Parquet (`cache_v4/connlog/<captura>.parquet`) los
extremos de cada conexión. No repite el emparejamiento flujo-conexión, que es lo caro.

Origen: en la validación dejando una captura fuera, las falsas alarmas de 42-1 y 49-1 resultaron
ser errores de etiqueta. Una auditoría de conexiones repetidas desde el
equipo infectado encontró otros casos, cada uno verificado en la carga útil del PCAP original.

Reglas (solo cambian flujos hoy benignos; M3 además da familia al P2P que R2 dejó sin familia):

  R1b/R2b  Escaneo con respuesta. Como R1/R2, pero con `conn_state = RSTO`: el destino respondió
           SYN-ACK y el escáner, que usa sockets crudos, cortó con RST. El conn.log de IoT-23 solo
           marca como escaneo los intentos sin respuesta. Abanico contado en el conn.log (estados de
           R1 más RSTO) con la misma ventana y el mismo umbral de R1.
  M1..M5   Reglas manuales por extremo de la conexión, en cualquier sentido (ver `MANUAL`).

Prioridad: M > R1b > R2b. Escribe en su sitio el Parquet de etiquetas (mismo esquema) y un
archivo pequeño con los cambios de cada flujo (`output_v4/relabel_iot23_v3/enmienda/`). Idempotente:
una segunda pasada no encuentra nada que cambiar. Si se repite `relabel_iot23 relabel --force`,
la enmienda se pierde y hay que volver a aplicarla.

Uso: python -m training_v4.relabel_amend [--dry-run] [--only CAPTURA]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import time
from pathlib import Path

import duckdb

from . import guard

VERSION = "iot23_enmienda@1.0.0"
LABELS_DIR = guard.CACHE_ROOT / "relabel_iot23_v3"
CONNLOG_DIR = guard.CACHE_ROOT / "connlog"
OUT_DIR = guard.OUTPUT_ROOT / "relabel_iot23_v3" / "enmienda"
SCAN_STATES_EXTRA = ("RSTO",)

# Cada regla: captura, extremo externo (IP o None = cualquiera externa), puerto del extremo externo
# (exacto o mínimo), protocolo, etiqueta detallada nueva y evidencia en la carga útil.
MANUAL = [
    {"id": "M1", "capture": "CTU-IoT-Malware-Capture-42-1", "ext_ip": "185.244.25.183", "ext_port": 4975,
     "proto": 6, "detailed": "C&C",
     "evidence": "bot IRC: NICK MYDWOA / USER PUFS y PING/PONG con irc.MoneyZ.gov; empieza 2 s después de "
                 "la descarga del malware y reintenta cada ~3 s"},
    {"id": "M2", "capture": "CTU-IoT-Malware-Capture-34-1", "ext_ip": "185.244.25.235", "ext_port": 80,
     "proto": 6, "detailed": "FileDownload",
     "evidence": "descargas HTTP con User-Agent Wget/1.18 desde el servidor que hace de C&C IRC (puerto 6667)"},
    {"id": "M3", "capture": "CTU-IoT-Malware-Capture-9-1", "ext_ip": None, "ext_port_min": 1024,
     "ext_port_excl": (1900, 5353), "proto": 17, "detailed": "C&C", "refine_r2": True,
     "evidence": "P2P de Hajime: el 95 % de los paquetes UDP del equipo a puertos altos son DHT de BitTorrent "
                 "(bencode) y el resto uTP"},
    {"id": "M4", "capture": "CTU-IoT-Malware-Capture-9-1", "ext_ip": "189.126.77.220", "ext_port": 23,
     "proto": 6, "detailed": "-",
     "evidence": "sesión telnet del equipo infectado con un MikroTik (propagación de Hajime por telnet); "
                 "ataque sin familia verificable"},
    {"id": "M5", "capture": "CTU-IoT-Malware-Capture-3-1", "ext_ip": "31.43.155.196", "ext_port": 22,
     "proto": 6, "detailed": "-",
     "evidence": "76 conexiones SSH con datos al mismo destino en 6 min (Muhstik hace fuerza bruta SSH); "
                 "ataque sin familia verificable"},
]

PRIVATE = ("(ext LIKE '192.168.%' OR ext LIKE '10.%' OR regexp_matches(ext, '^172\\.(1[6-9]|2[0-9]|3[01])\\.') "
           "OR ext LIKE '%:%' OR TRY_CAST(split_part(ext, '.', 1) AS INTEGER) >= 224 OR ext = '0.0.0.0')")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _q(p) -> str:
    return "'" + str(p).replace("'", "''") + "'"


def _lit(s) -> str:
    return "NULL" if s is None else "'" + str(s).replace("'", "''") + "'"


def manual_condition(rule: dict, ip: str) -> str:
    """Condición SQL sobre la tabla `j` (flujo + conexión del conn.log con `ext`, `ext_port`)."""
    c = [f"j.proto = {int(rule['proto'])}"]
    if rule.get("ext_ip"):
        c.append(f"j.ext = {_lit(rule['ext_ip'])}")
    else:
        c.append(f"NOT {PRIVATE.replace('ext', 'j.ext')}")
    if "ext_port" in rule:
        c.append(f"j.ext_port = {int(rule['ext_port'])}")
    if "ext_port_min" in rule:
        c.append(f"j.ext_port >= {int(rule['ext_port_min'])}")
    if rule.get("ext_port_excl"):
        c.append(f"j.ext_port NOT IN ({', '.join(str(int(p)) for p in rule['ext_port_excl'])})")
    base = "j.label_corrected = 'Benign'"
    if rule.get("refine_r2"):
        base = f"({base} OR (j.correction_rule = 'R2' AND j.detailed_corrected = '-'))"
    return f"({base} AND j.match_status = 'matched' AND {' AND '.join(c)})"


def amend_one(con, meta_path: Path, dry_run: bool = False) -> dict | None:
    meta = json.loads(meta_path.read_text())
    p = meta["params"]
    ip, r1, cap = p.get("infected_ip"), p.get("r1"), p["capture"]
    src = meta_path.name.replace(".meta.json", "")
    lab = LABELS_DIR / f"{src}.parquet"
    zl = CONNLOG_DIR / f"{cap}.parquet"
    if not ip or not r1:
        return None                                    # honeypot o sin equipo infectado conocido
    if not zl.exists():
        raise FileNotFoundError(f"{cap}: falta el conn.log en Parquet {zl}")
    rules = [m for m in MANUAL if m["capture"] == cap]
    W, N = float(r1["window_s"]), int(r1["min_dst_ips"])
    states = ", ".join(_lit(s) for s in sorted(set(r1["states"]) | set(SCAN_STATES_EXTRA)))
    # Identificador estable de cada fila: su posición en el Parquet (no se carga el archivo en memoria)
    con.execute(f"""CREATE OR REPLACE TEMP VIEW l AS SELECT file_row_number AS rid, * EXCLUDE (file_row_number)
                    FROM read_parquet({_q(lab)}, file_row_number = true)""")
    # Solo los flujos que pueden cambiar, con los extremos de la conexión vistos desde el equipo infectado
    con.execute(f"""CREATE OR REPLACE TEMP TABLE j AS
        SELECT l.rid, l.label_corrected, l.detailed_corrected, l.correction_rule, l.label_connlog,
               l.match_status, l.match_dir, l.conn_state, z.proto, z.orig_h, z.resp_p,
               CAST(floor(z.ts / {W}) AS BIGINT) AS b,
               CASE WHEN z.orig_h = {_lit(ip)} THEN z.resp_h ELSE z.orig_h END AS ext,
               CASE WHEN z.orig_h = {_lit(ip)} THEN z.resp_p ELSE z.orig_p END AS ext_port
        FROM l JOIN read_parquet({_q(zl)}) z ON z.uid = l.zeek_uid
        WHERE (l.label_corrected = 'Benign' OR (l.correction_rule = 'R2' AND l.detailed_corrected = '-'))
          AND (z.orig_h = {_lit(ip)} OR z.resp_h = {_lit(ip)})""")
    cand = (f"(j.label_corrected = 'Benign' AND j.label_connlog = 'Benign' AND j.match_status = 'matched' "
            f"AND j.match_dir = 'fwd' AND j.conn_state IN ({', '.join(_lit(s) for s in SCAN_STATES_EXTRA)}) "
            f"AND j.orig_h = {_lit(ip)})")
    elig = f"orig_h = {_lit(ip)} AND conn_state IN ({states})"
    bucket = f"CAST(floor(ts / {W}) AS BIGINT)"
    cases_rule, cases_det, cases_reason = [], [], []
    for m in rules:
        cond = manual_condition(m, ip)
        cases_rule.append(f"WHEN {cond} THEN '{m['id']}'")
        cases_det.append(f"WHEN {cond} THEN {_lit(m['detailed'])}")
        cases_reason.append(f"WHEN {cond} THEN {_lit(m['id'] + ' (' + VERSION + '): ' + m['evidence'])} "
                            f"|| '; antes ' || j.label_corrected || '/' || j.detailed_corrected || ' (' || j.correction_rule || ')'")
    r1b = "(fan.b IS NOT NULL AND j.proto = 6)"
    r2b = "(fan2.b IS NOT NULL)"
    cases_rule += [f"WHEN {cand} AND {r1b} THEN 'R1b'", f"WHEN {cand} AND {r2b} THEN 'R2b'"]
    cases_det += [f"WHEN {cand} AND ({r1b} OR {r2b}) THEN CASE WHEN j.proto = 6 THEN 'PartOfAHorizontalPortScan' ELSE '-' END"]
    said = "'; conn.log.labeled decia ' || j.label_connlog"
    cases_reason += [
        f"WHEN {cand} AND {r1b} THEN 'R1b ({VERSION}): saliente de {ip} con conn_state=' || j.conn_state || ' al puerto ' "
        f"|| j.resp_p || '/' || j.proto || ' (escaneo con respuesta); abanico ' || fan.fanout || ' IP en {W:g} s' || {said}",
        f"WHEN {cand} AND {r2b} THEN 'R2b ({VERSION}): saliente de {ip} con conn_state=' || j.conn_state || "
        f"' (cualquier puerto) /' || j.proto || ' (escaneo con respuesta); abanico del host ' || fan2.fanout || ' IP en {W:g} s' || {said}"]
    con.execute(f"""CREATE OR REPLACE TEMP TABLE ch AS
        WITH e AS (SELECT resp_h, resp_p, proto, {bucket} AS b FROM read_parquet({_q(zl)})
                   WHERE {elig} AND proto IN (6, 17) AND {bucket} IN (SELECT DISTINCT b FROM j WHERE {cand})),
             fan AS (SELECT resp_p, proto, b, count(DISTINCT resp_h) AS fanout FROM e WHERE proto = 6
                     GROUP BY ALL HAVING count(DISTINCT resp_h) >= {N}),
             fan2 AS (SELECT proto, b, count(DISTINCT resp_h) AS fanout FROM e
                      GROUP BY ALL HAVING count(DISTINCT resp_h) >= {N}),
             x AS (SELECT j.rid, CASE {' '.join(cases_rule)} END AS rule,
                          CASE {' '.join(cases_det)} END AS det,
                          CASE {' '.join(cases_reason)} END AS reason
                   FROM j LEFT JOIN fan ON fan.resp_p = j.resp_p AND fan.proto = j.proto AND fan.b = j.b
                          LEFT JOIN fan2 ON fan2.proto = j.proto AND fan2.b = j.b)
        SELECT * FROM x WHERE rule IS NOT NULL""")
    n_dup = con.execute("SELECT count(*) - count(DISTINCT rid) FROM ch").fetchone()[0]
    if n_dup:
        raise RuntimeError(f"{src}: {n_dup} flujos con más de una conexión del conn.log en la enmienda")
    by_rule = dict(con.execute("""SELECT ch.rule, sum(l.n_rows) FROM ch JOIN l ON l.rid = ch.rid
                                  GROUP BY 1 ORDER BY 1""").fetchall())
    n = int(sum(by_rule.values()))
    res = {"source_file": src, "capture": cap, "infected_ip": ip, "n_changed_rows": n,
           "by_rule": {k: int(v) for k, v in by_rule.items()}}
    if dry_run or n == 0:
        return res
    cols = [c[0] for c in con.execute("DESCRIBE l").fetchall() if c[0] != "rid"]
    sel = ", ".join(
        "CASE WHEN ch.rid IS NOT NULL THEN 'Malicious' ELSE l.label_corrected END AS label_corrected" if c == "label_corrected"
        else "CASE WHEN ch.rid IS NOT NULL THEN ch.det ELSE l.detailed_corrected END AS detailed_corrected" if c == "detailed_corrected"
        else "CASE WHEN ch.rid IS NOT NULL THEN ch.rule ELSE l.correction_rule END AS correction_rule" if c == "correction_rule"
        else "CASE WHEN ch.rid IS NOT NULL THEN ch.reason ELSE l.correction_reason END AS correction_reason" if c == "correction_reason"
        else f'l."{c}"' for c in cols)
    out_changes = guard.assert_writable(OUT_DIR / f"{src}.cambios.parquet")
    out_changes.parent.mkdir(parents=True, exist_ok=True)
    con.execute(f"""COPY (SELECT l.obs_hash, l.n_rows, l.label_corrected AS label_antes, l.detailed_corrected AS detailed_antes,
                          l.correction_rule AS regla_antes, 'Malicious' AS label_despues, ch.det AS detailed_despues,
                          ch.rule AS regla_despues, ch.reason AS motivo
                   FROM ch JOIN l ON l.rid = ch.rid ORDER BY l.obs_hash) TO {_q(out_changes)} (FORMAT parquet, COMPRESSION zstd)""")
    tmp = guard.assert_writable(LABELS_DIR / f".{src}.enmienda.tmp.parquet")
    con.execute(f"""COPY (SELECT {sel} FROM l LEFT JOIN ch ON ch.rid = l.rid ORDER BY l.rid)
                    TO {_q(tmp)} (FORMAT parquet, COMPRESSION zstd)""")
    tag = _lit(f"%({VERSION})%")
    n_in, tag_in = con.execute(f"SELECT count(*), count(*) FILTER (WHERE correction_reason LIKE {tag}) FROM l").fetchone()
    n_out, tag_out = con.execute(f"""SELECT count(*), count(*) FILTER (WHERE correction_reason LIKE {tag})
                                     FROM read_parquet({_q(tmp)})""").fetchone()
    n_ch = con.execute("SELECT count(*) FROM ch").fetchone()[0]
    if n_in != n_out or tag_out != tag_in + n_ch:
        tmp.unlink()
        raise RuntimeError(f"{src}: verificación fallida (filas {n_in} -> {n_out}; marcadas {tag_in} + {n_ch} -> {tag_out})")
    os.replace(tmp, guard.assert_writable(lab))
    dist = con.execute(f"""SELECT label_corrected, detailed_corrected, correction_rule, count(*) AS n_obs, sum(n_rows) AS n_rows
                           FROM read_parquet({_q(lab)}) GROUP BY ALL ORDER BY n_rows DESC LIMIT 60""")
    names = [d[0] for d in dist.description]
    meta.setdefault("labels_corrected_antes_enmienda", meta.get("labels_corrected"))
    meta["labels_corrected"] = [dict(zip(names, r)) for r in dist.fetchall()]
    meta.setdefault("enmiendas", []).append({
        "version": VERSION, "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "n_cambios_filas": n,
        "por_regla": res["by_rule"], "cambios": os.path.relpath(out_changes, guard.DATASETS_ROOT),
        "reglas_manuales": [{k: m[k] for k in ("id", "detailed", "evidence")} for m in rules]})
    guard.safe_write_text(meta_path, json.dumps(meta, indent=1, ensure_ascii=False, default=str))
    res["changes_file"] = str(out_changes)
    return res


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="relabel_amend", description=__doc__.split("\n")[1])
    ap.add_argument("--dry-run", action="store_true", help="solo cuenta lo que cambiaría")
    ap.add_argument("--only", action="append", help="solo esta captura (p. ej. CTU-IoT-Malware-Capture-42-1)")
    a = ap.parse_args(argv)
    con = duckdb.connect()
    tmpdir = guard.safe_mkdir(guard.CACHE_ROOT / "tmp" / "relabel_amend")
    con.execute(f"SET threads = 6; SET memory_limit = '4GB'; SET temp_directory = {_q(tmpdir)}")
    results = []
    for mp in sorted(Path(p) for p in glob.glob(str(LABELS_DIR / "*.meta.json"))):
        cap = json.loads(mp.read_text())["params"]["capture"]
        if a.only and cap not in a.only and cap.replace("CTU-IoT-Malware-Capture-", "") not in a.only:
            continue
        r = amend_one(con, mp, a.dry_run)
        if r and r["n_changed_rows"]:
            results.append(r)
            log(f"{'(simulación) ' if a.dry_run else ''}{cap} [{r['source_file']}]: {r['n_changed_rows']:,} flujos "
                f"cambian {r['by_rule']}")
    total = sum(r["n_changed_rows"] for r in results)
    log(f"total: {total:,} flujos en {len(results)} capturas ({VERSION})")
    if not a.dry_run and results:
        guard.safe_write_text(OUT_DIR / "resumen.json", json.dumps(
            {"version": VERSION, "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "total_filas": total,
             "capturas": results, "reglas_manuales": MANUAL}, indent=1, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()

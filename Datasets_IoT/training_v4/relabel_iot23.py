"""Reetiquetado de IoT-23 a partir de los ``conn.log.labeled`` originales.

Uso (desde ``Datasets_IoT``)::

    python -m training_v4.relabel_iot23 parse   [--capture NOMBRE] [--force]
    python -m training_v4.relabel_iot23 map     [--only SOURCE_FILE] [--force]
    python -m training_v4.relabel_iot23 relabel [--only SOURCE_FILE] [--rules R1] [--force]
    python -m training_v4.relabel_iot23 report

Principios: el cruce exige 5-tupla (en cualquier sentido), protocolo y
solapamiento temporal; nunca se asigna una etiqueta por defecto (sin
coincidencia = ``unmatched``, candidatos con etiquetas distintas = ``conflict``);
la etiqueta original nunca se sobrescribe. Ver training_v4/README.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

try:
    from . import guard
except ImportError:                                    # ejecutado como script suelto
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from training_v4 import guard
if str(guard.DATASETS_ROOT) not in sys.path:
    sys.path.insert(0, str(guard.DATASETS_ROOT))
from extractor_v4 import connlog  # noqa: E402

RAW_ROOT = guard.DATASETS_ROOT / "data" / "iot23_crudo"
ROWS_DIR = guard.CACHE_ROOT / "rows" / "IoT-23"
CONN_DIR = guard.CACHE_ROOT / "connlog"
OUT_DIR = guard.CACHE_ROOT / "relabel_iot23"
TMP_DIR = guard.CACHE_ROOT / "tmp"
REPORT_DIR = guard.OUTPUT_ROOT / "relabel_iot23"
MAPPING = CONN_DIR / "mapping.json"

# CSV derivados de otra captura: subconjuntos; no se reetiquetan por separado.
# Valor: captura de la que derivan (None = no consta; el autor puede completarlo).
DERIVED_SOURCES = {
    "telnet": None,
    "malware-capture-35-1-port-23": "CTU-IoT-Malware-Capture-35-1",
}
DEFAULT_OFFSETS_H = list(range(-12, 13))
ICMP_SQL = "(1, 58)"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def q(path) -> str:
    """Ruta como literal SQL."""
    return "'" + str(path).replace("'", "''") + "'"


def lit(s) -> str:
    return "NULL" if s is None else "'" + str(s).replace("'", "''") + "'"


def connect(args):
    import duckdb
    tmp = guard.safe_mkdir(args.tmp_dir)
    con = duckdb.connect(":memory:")
    con.execute(f"SET memory_limit={lit(args.memory_limit)}")
    con.execute(f"SET temp_directory={q(tmp)}")
    con.execute(f"SET threads={int(args.threads)}")
    con.execute("SET preserve_insertion_order=false")
    return con


def write_json(path, obj) -> None:
    guard.assert_writable(path)
    guard.assert_writable(str(path) + ".tmp")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connlog.write_json(path, obj)


def read_json(path, default=None):
    if not Path(path).exists():
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def file_sig(path) -> dict:
    st = os.stat(path)
    return {"size": st.st_size, "mtime": int(st.st_mtime)}


def list_sources(args) -> list[str]:
    names = sorted(p.name[:-len(".parquet")] for p in Path(args.rows_dir).glob("*.parquet"))
    if args.only:
        missing = [o for o in args.only if o not in names]
        if missing:
            raise SystemExit(f"--only: no hay caché de filas para {missing} en {args.rows_dir}")
        names = [n for n in names if n in args.only]
    return names


# ── SQL comun ────────────────────────────────────────────────────────────────

def keyed(inner: str, ip1: str, p1: str, ip2: str, p2: str) -> str:
    """Anade la clave canonica sin sentido: (a_ip, a_p, b_ip, b_p, proto), ``sw``
    (si se invirtio el orden) y ``k`` (hash para el join). En ICMP los puertos
    valen 0 en la clave: Zeek guarda ahi tipo y codigo, el CSV no."""
    return f"""
SELECT *, hash(a_ip, a_p, b_ip, b_p, proto) AS k FROM (
 SELECT *, CASE WHEN sw THEN {ip2} ELSE {ip1} END AS a_ip, CASE WHEN sw THEN kp2 ELSE kp1 END AS a_p,
           CASE WHEN sw THEN {ip1} ELSE {ip2} END AS b_ip, CASE WHEN sw THEN kp1 ELSE kp2 END AS b_p FROM (
  SELECT *, coalesce({ip1} > {ip2} OR ({ip1} = {ip2} AND kp1 > kp2), false) AS sw FROM (
   SELECT *, CASE WHEN proto IN {ICMP_SQL} THEN 0 ELSE coalesce({p1}, 0) END AS kp1,
             CASE WHEN proto IN {ICMP_SQL} THEN 0 ELSE coalesce({p2}, 0) END AS kp2 FROM ({inner}) q0) q1) q2) q3"""


def flows_sql(rows_path) -> str:
    """Flujos de la caché: una fila por combinacion distinta de los datos que
    intervienen en el cruce (n_rows = filas de la caché que colapsan en ella)."""
    return f"""
SELECT obs_hash, lower(src_ip) AS src_ip, src_port, lower(dst_ip) AS dst_ip, dst_port,
       CAST(Protocol AS INTEGER) AS proto, epoch(ts) AS t_csv,
       CASE WHEN "Flow Duration" IS NULL OR isnan("Flow Duration") OR "Flow Duration" < 0
            THEN 0.0 ELSE "Flow Duration" / 1e6 END AS dur,
       label_raw, detailed_raw, count(*) AS n_rows
FROM read_parquet({q(rows_path)})
GROUP BY ALL"""


def zeek_sql(conn_path) -> str:
    return keyed(f"""
SELECT uid, orig_h, orig_p, resp_h, resp_p, CAST(proto AS INTEGER) AS proto, ts AS zt,
       coalesce(duration, 0.0) AS zdur, label, detailed_label, conn_state, history, service
FROM read_parquet({q(conn_path)}) WHERE proto IS NOT NULL AND ts IS NOT NULL""",
                 "orig_h", "orig_p", "resp_h", "resp_p")


JOIN_KEYS = ("f.k = z.k AND f.a_ip = z.a_ip AND f.a_p = z.a_p AND f.b_ip = z.b_ip "
             "AND f.b_p = z.b_p AND f.proto = z.proto")


# ── parse ────────────────────────────────────────────────────────────────────

def cmd_parse(args) -> None:
    raw = Path(args.raw_root)
    if not raw.exists():
        raise SystemExit(f"no existe la descarga: {raw}")
    caps = connlog.find_conn_logs(raw)
    if args.capture:
        caps = {k: v for k, v in caps.items() if any(c.lower() in k.lower() for c in args.capture)}
    if not caps:
        raise SystemExit(f"no se encontro ningun conn.log.labeled bajo {raw}")
    out_dir = guard.safe_mkdir(args.conn_dir)
    con = connect(args)
    for name, info in caps.items():
        out = out_dir / f"{name}.parquet"
        st_path = out_dir / f"{name}.stats.json"
        sig = file_sig(info["path"])
        old = read_json(st_path)
        if not args.force and old and out.exists() and old.get("source_sig") == sig:
            log(f"parse {name}: ya hecho ({old.get('rows', 0):,} conexiones)")
            continue
        log(f"parse {name}: {info['path']} ({sig['size'] / 2**20:,.0f} MiB)")
        guard.assert_writable(out)
        guard.assert_writable(str(out) + ".tmp")
        t0 = time.time()
        st = connlog.parse_to_parquet(info["path"], out, batch_rows=args.batch_rows)
        top = con.execute(f"""
            SELECT orig_h, count(*) AS n FROM read_parquet({q(out)})
            WHERE regexp_matches(orig_h, '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)')
            GROUP BY 1 ORDER BY 2 DESC LIMIT 5""").fetchall()
        rd = connlog.readme_info(info["readme"])
        rd.pop("text_lower", None)
        st.update({"capture": name, "source": info["path"], "source_sig": sig, "readme": info["readme"],
                   "readme_info": rd, "top_internal_orig": [[ip, n] for ip, n in top],
                   "elapsed_s": round(time.time() - t0, 1)})
        write_json(st_path, st)
        log(f"  {st['rows']:,} conexiones, {st['bad_lines']:,} lineas descartadas, {st['elapsed_s']} s")


def load_captures(args) -> dict[str, dict]:
    caps = {}
    for p in sorted(Path(args.conn_dir).glob("*.stats.json")):
        st = read_json(p)
        pq = Path(args.conn_dir) / f"{st['capture']}.parquet"
        if pq.exists():
            st["parquet"] = str(pq)
            caps[st["capture"]] = st
    return caps


# ── map ──────────────────────────────────────────────────────────────────────

def csv_stats(con, rows_path) -> dict:
    n, lo, hi = con.execute(f"""
        SELECT count(*), approx_quantile(epoch(ts), 0.01), approx_quantile(epoch(ts), 0.99)
        FROM read_parquet({q(rows_path)})""").fetchone()
    top = con.execute(f"""
        SELECT src_ip, count(*) AS n FROM read_parquet({q(rows_path)})
        WHERE regexp_matches(src_ip, '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)')
        GROUP BY 1 ORDER BY 2 DESC LIMIT 3""").fetchall()
    return {"n_rows": n, "ts_p01": lo, "ts_p99": hi, "top_internal_src": [[ip, c] for ip, c in top]}


def build_sample(con, rows_path, args) -> int:
    """Muestra reproducible de flujos TCP/UDP, uno por 5-tupla (acota el coste)."""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE s AS
        WITH d AS (SELECT * FROM ({keyed(flows_sql(rows_path), 'src_ip', 'src_port', 'dst_ip', 'dst_port')}) x
                   WHERE proto IN (6, 17) AND t_csv IS NOT NULL
                   QUALIFY row_number() OVER (PARTITION BY k ORDER BY t_csv, obs_hash) = 1)
        SELECT row_number() OVER () AS fid, * FROM
          (SELECT * FROM d USING SAMPLE reservoir({int(args.sample_rows)} ROWS) REPEATABLE ({int(args.seed)})) y""")
    return con.execute("SELECT count(*) FROM s").fetchone()[0]


def offset_rates(con, conn_path, n_sample: int, args) -> dict[str, float]:
    """Tasa de coincidencia de la muestra para cada desfase candidato (s)."""
    offs = sorted({float(h) * 3600.0 for h in args.offsets_h})
    vals = ", ".join(f"({o})" for o in offs)
    tol, res = float(args.tolerance), float(args.ts_resolution)
    rows = con.execute(f"""
        WITH pairs AS (
          SELECT f.fid, z.zt - f.t_csv AS d, f.dur, z.zdur
          FROM s f JOIN ({zeek_sql(conn_path)}) z ON {JOIN_KEYS})
        SELECT o.off, count(DISTINCT p.fid) FROM pairs p, (VALUES {vals}) o(off)
        WHERE p.d <= o.off + p.dur + {res} + {tol} AND p.d + p.zdur >= o.off - {tol}
        GROUP BY o.off""").fetchall()
    got = {float(o): c for o, c in rows}
    return {str(int(o)): round(got.get(o, 0) / max(n_sample, 1), 4) for o in offs}


def best_offset(rates: dict[str, float]) -> tuple[int, float, bool]:
    ranked = sorted(rates.items(), key=lambda kv: (-kv[1], abs(int(kv[0]))))
    off, rate = int(ranked[0][0]), ranked[0][1]
    ambiguous = len(ranked) > 1 and rate > 0 and ranked[1][1] >= 0.95 * rate
    return off, rate, ambiguous


def propose(src: str, cs: dict, caps: dict, args) -> list[dict]:
    """Candidatas: por nombre, por README y por rango temporal + IP dominante."""
    sl = src.lower()
    dom = cs["top_internal_src"][0][0] if cs["top_internal_src"] else None
    slack = max(abs(h) for h in args.offsets_h) * 3600.0
    out = []
    for name, st in caps.items():
        why = []
        nl = name.lower()
        if nl == sl or nl in sl or sl in nl:
            why.append("nombre")
        ri = st.get("readme_info") or {}
        if any(sl.startswith(p.lower()) or p.lower().startswith(sl) for p in ri.get("pcap_names", [])):
            why.append("README")
        frac = 0.0
        if cs["ts_p01"] is not None and st.get("ts_min") is not None:
            lo, hi = cs["ts_p01"] - slack, cs["ts_p99"] + slack
            ov = min(hi, st["ts_max"]) - max(lo, st["ts_min"])
            span = max(cs["ts_p99"] - cs["ts_p01"], 1.0)
            frac = max(0.0, min(1.0, ov / span))
        same_ip = bool(dom and any(ip == dom for ip, _ in st.get("top_internal_orig", [])[:2]))
        if frac > 0:
            why.append("tiempo")
        if same_ip:
            why.append("ip_dominante")
        score = 10 * ("nombre" in why) + 10 * ("README" in why) + (2 * same_ip + frac if frac > 0 else 0)
        if "nombre" in why or "README" in why or frac > 0:
            out.append({"capture": name, "proposed_by": why, "time_overlap_frac": round(frac, 3),
                        "same_dominant_ip": same_ip, "score": round(score, 3)})
    out.sort(key=lambda c: -c["score"])
    strong = [c for c in out if c["score"] >= 10]
    weak = [c for c in out if c["score"] < 10][:args.max_candidates]
    return strong + weak


def cmd_map(args) -> None:
    caps = load_captures(args)
    if not caps:
        raise SystemExit("no hay capturas parseadas; ejecutar antes el subcomando parse")
    mp = read_json(args.mapping, {"version": 1, "sources": {}})
    con = connect(args)
    for src in list_sources(args):
        old = mp["sources"].get(src)
        if old and not args.force:
            log(f"map {src}: ya en mapping.json ({old.get('status')}); --force para rehacer")
            continue
        if old and old.get("reviewed"):
            log(f"map {src}: marcado reviewed por el autor; no se toca")
            continue
        if src in DERIVED_SOURCES:
            mp["sources"][src] = {
                "status": "derived", "relabel": False, "capture": None,
                "subset_of_capture": DERIVED_SOURCES[src], "reviewed": False,
                "note": "CSV derivado (subconjunto de otra captura); no se reetiqueta por separado"}
            write_json(args.mapping, mp)
            log(f"map {src}: derivado, no se reetiqueta")
            continue
        rows_path = Path(args.rows_dir) / f"{src}.parquet"
        cs = csv_stats(con, rows_path)
        cands = propose(src, cs, caps, args)
        n_s = build_sample(con, rows_path, args) if cands else 0
        for c in cands:
            rates = offset_rates(con, caps[c["capture"]]["parquet"], n_s, args)
            c["offset_rates"] = {k: v for k, v in rates.items() if v > 0}
            c["best_offset_s"], c["best_rate"], c["offset_ambiguous"] = best_offset(rates)
            log(f"map {src}: {c['capture']} por {c['proposed_by']} -> tasa {c['best_rate']:.3f} "
                f"con desfase {c['best_offset_s']} s")
        cands.sort(key=lambda c: (-c.get("best_rate", 0.0), -c["score"]))
        entry = {"status": "unmapped", "relabel": False, "capture": None, "clock_offset_s": None,
                 "sample_match_rate": None, "reviewed": False,
                 "evidence": {"csv": cs, "sample_rows": n_s, "tolerance_s": args.tolerance,
                              "ts_resolution_s": args.ts_resolution, "candidates": cands}}
        if cands and cands[0]["best_rate"] > 0:
            b = cands[0]
            rival = cands[1]["best_rate"] if len(cands) > 1 else 0.0
            ok = (b["best_rate"] >= args.min_rate and rival < 0.8 * b["best_rate"]
                  and not b["offset_ambiguous"])
            notes = []
            if b["best_rate"] < args.min_rate:
                notes.append(f"tasa de la muestra por debajo de {args.min_rate}")
            if rival >= 0.8 * b["best_rate"]:
                notes.append("otra captura candidata coincide casi igual")
            if b["offset_ambiguous"]:
                notes.append("dos desfases de reloj coinciden casi igual")
            st = caps[b["capture"]]
            ip, ip_src = connlog.ip_from_name(src), "nombre del CSV/pcap"
            if ip is None:
                ip = (st.get("readme_info") or {}).get("infected_ip")
                ip_src = "README" if ip else None
            entry.update({"status": "confirmed" if ok else "needs_review", "relabel": True,
                          "capture": b["capture"], "proposed_by": b["proposed_by"],
                          "clock_offset_s": b["best_offset_s"], "sample_match_rate": b["best_rate"],
                          "is_malware_capture": "malware" in b["capture"].lower(),
                          "infected_ip": ip, "infected_ip_source": ip_src, "notes": notes})
        mp["sources"][src] = entry
        mp["generated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        write_json(args.mapping, mp)                     # reanudable: se guarda tras cada CSV
        log(f"map {src}: {entry['status']} -> {entry['capture']}")
    log(f"mapping en {args.mapping}. Revisar las entradas needs_review / unmapped; para aceptar una, "
        f"corregir 'capture' / 'clock_offset_s' y poner \"reviewed\": true.")


# ── relabel ──────────────────────────────────────────────────────────────────

def r1_config(args) -> dict | None:
    """Parámetros comunes de las reglas de escaneo.

    R1: abanico de IP de destino por (puerto, protocolo, ventana) desde el host infectado.
    R2 (2026-11-24): abanico por (protocolo, ventana) sin mirar el puerto; cubre escaneos a
    puertos aleatorios (p. ej. Hide and Seek en la captura 1-1), que R1 no ve. Comparten
    estados, protocolos, umbral de IP y ventana. R1 tiene precedencia cuando ambas aplican.
    """
    rules = sorted(set(args.rules or []) & {"R1", "R2"})
    if not rules:
        return None
    return {"rules": rules, "states": sorted(set(args.r1_states)), "protos": sorted(set(args.r1_protos)),
            "r2_protos": sorted(set(args.r2_protos)),
            "min_dst_ips": int(args.r1_min_ips), "window_s": float(args.r1_window)}


def relabel_one(con, src: str, entry: dict, cap: dict, args) -> dict:
    rows_path = Path(args.rows_dir) / f"{src}.parquet"
    out = Path(args.out_dir) / f"{src}.parquet"
    meta_path = Path(args.out_dir) / f"{src}.meta.json"
    off = float(args.clock_offset if args.clock_offset is not None else entry.get("clock_offset_s") or 0.0)
    tol, res = float(args.tolerance), float(args.ts_resolution)
    r1 = r1_config(args)
    ip = entry.get("infected_ip") if entry.get("is_malware_capture") else None
    # H1 (2026-11-24): en capturas honeypot, lo que no tiene conexión en el conn.log es benigno
    # por escenario (IoT-23 las presenta como dispositivos reales sin infección). Decisión del autor.
    h1 = "H1" in (args.rules or []) and not entry.get("is_malware_capture")
    params = {"capture": cap["capture"], "clock_offset_s": off, "tolerance_s": tol, "ts_resolution_s": res,
              "r1": r1, "h1": h1, "infected_ip": ip, "diag_port": args.diag_port,
              "rows_sig": file_sig(rows_path), "conn_sig": file_sig(cap["parquet"])}
    ph = hashlib.sha1(json.dumps(params, sort_keys=True).encode()).hexdigest()
    old = read_json(meta_path)
    if not args.force and old and old.get("params_hash") == ph and out.exists():
        log(f"relabel {src}: ya hecho con los mismos parametros")
        return old
    guard.assert_writable(out)
    guard.assert_writable(str(out) + ".tmp")
    t_start = time.time()
    log(f"relabel {src} <- {cap['capture']} (desfase {off:+.0f} s, tolerancia {tol} s)")

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE f AS
        SELECT row_number() OVER () AS fid, *, t_csv + {off} AS t0
        FROM ({keyed(flows_sql(rows_path), 'src_ip', 'src_port', 'dst_ip', 'dst_port')}) x""")
    # Candidatas: misma clave y solapamiento de [t0, t0+dur(+resolucion)] con [zt, zt+zdur], con tolerancia.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE cand AS
        SELECT f.fid, z.uid, z.label, z.detailed_label, z.conn_state, z.history, z.service,
               least(f.t0 + f.dur + {res}, z.zt + z.zdur) - greatest(f.t0, z.zt) AS overlap_s,
               abs(f.t0 - z.zt) AS dstart,
               CASE WHEN f.sw = z.sw THEN 'fwd' ELSE 'rev' END AS match_dir
        FROM f JOIN ({zeek_sql(cap['parquet'])}) z ON {JOIN_KEYS}
         AND z.zt <= f.t0 + f.dur + {res} + {tol} AND z.zt + z.zdur >= f.t0 - {tol}""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE win AS
        SELECT c.*, a.n_cand, a.n_lab FROM
          (SELECT * FROM cand QUALIFY row_number() OVER
             (PARTITION BY fid ORDER BY overlap_s DESC, dstart ASC, uid ASC) = 1) c
          JOIN (SELECT fid, count(*) AS n_cand,
                       count(DISTINCT label || '|' || coalesce(detailed_label, '-')) AS n_lab
                FROM cand GROUP BY fid) a ON a.fid = c.fid""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE r AS
        SELECT f.fid, f.obs_hash, f.src_ip, f.dst_ip, f.dst_port, f.proto, f.t0, f.n_rows,
               f.label_raw AS label_orig, f.detailed_raw AS detailed_orig,
               w.label AS label_connlog, w.detailed_label AS detailed_connlog,
               CASE WHEN w.fid IS NULL THEN 'unmatched' WHEN w.n_lab > 1 THEN 'conflict'
                    ELSE 'matched' END AS match_status,
               w.match_dir, w.overlap_s, w.uid AS zeek_uid, w.conn_state, w.history, w.service,
               coalesce(w.n_cand, 0) AS n_candidates
        FROM f LEFT JOIN win w ON w.fid = f.fid""")
    con.execute("DROP TABLE cand; DROP TABLE win; DROP TABLE f")

    r1_note = None
    rules = set(r1["rules"]) if r1 else set()
    fan_ctes, fan_joins = [], []
    hit1 = hit2 = "false"
    r1_reason = r2_reason = "NULL"
    if r1 and ip:
        states = ", ".join(lit(s) for s in r1["states"])
        protos = ", ".join(str(int(p)) for p in r1["protos"])
        elig = (f"(r.match_status = 'matched' AND r.match_dir = 'fwd' AND r.src_ip = {lit(ip)} "
                f"AND r.proto IN ({protos}) AND r.conn_state IN ({states}))")
        bucket = f"CAST(floor(r.t0 / {r1['window_s']}) AS BIGINT)"
        said = "conn.log.labeled decia ' || r.label_connlog || '/' || coalesce(r.detailed_connlog, '-')"
        if "R1" in rules:
            fan_ctes.append(f"""fan AS (SELECT r.dst_port, r.proto, {bucket} AS b, count(DISTINCT r.dst_ip) AS fanout
                      FROM r WHERE {elig} GROUP BY ALL HAVING count(DISTINCT r.dst_ip) >= {r1['min_dst_ips']})""")
            fan_joins.append(f"LEFT JOIN fan ON fan.dst_port = r.dst_port AND fan.proto = r.proto "
                             f"AND fan.b = {bucket} AND {elig}")
            hit1 = "coalesce(fan.fanout IS NOT NULL AND r.label_connlog = 'Benign', false)"
            r1_reason = (f"'R1: saliente de {ip} con conn_state=' || r.conn_state || ' al puerto ' || r.dst_port "
                         f"|| '/' || r.proto || '; abanico ' || fan.fanout || ' IP en {r1['window_s']:g} s; {said}")
        if "R2" in rules:
            protos2 = ", ".join(str(int(p)) for p in r1["r2_protos"])
            elig2 = (f"(r.match_status = 'matched' AND r.match_dir = 'fwd' AND r.src_ip = {lit(ip)} "
                     f"AND r.proto IN ({protos2}) AND r.conn_state IN ({states}))")
            fan_ctes.append(f"""fan2 AS (SELECT r.proto, {bucket} AS b, count(DISTINCT r.dst_ip) AS fanout
                      FROM r WHERE {elig2} GROUP BY ALL HAVING count(DISTINCT r.dst_ip) >= {r1['min_dst_ips']})""")
            fan_joins.append(f"LEFT JOIN fan2 ON fan2.proto = r.proto AND fan2.b = {bucket} AND {elig2}")
            hit2 = f"coalesce(fan2.fanout IS NOT NULL AND r.label_connlog = 'Benign' AND NOT {hit1}, false)"
            r2_reason = (f"'R2: saliente de {ip} con conn_state=' || r.conn_state || ' (cualquier puerto) /' "
                         f"|| r.proto || '; abanico del host ' || fan2.fanout || ' IP en {r1['window_s']:g} s; {said}")
    elif r1:
        r1_note = f"{'/'.join(sorted(rules))} pedida pero no aplicada: captura no maliciosa o sin IP de host infectado conocida"
        log(f"  {r1_note}")
    fan_cte = ", ".join(fan_ctes) or "fan AS (SELECT 1 AS x)"
    fan_join = " ".join(fan_joins)
    hit = f"({hit1} OR {hit2})"
    usable = "(r.match_status = 'matched' AND r.label_connlog <> '-')"
    hitH = "(r.match_status = 'unmatched')" if h1 else "false"
    det_fix = ("CASE WHEN r.label_connlog = 'Benign' AND coalesce(r.detailed_connlog, '-') IN ('-', '') "
               "THEN 'Benign' ELSE r.detailed_connlog END")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE o AS
        WITH {fan_cte}
        SELECT r.obs_hash, r.label_orig, r.detailed_orig, r.label_connlog, r.detailed_connlog,
               r.match_status, r.match_dir, r.overlap_s, r.zeek_uid, r.conn_state, r.history, r.service,
               CAST({off} AS DOUBLE) AS clock_offset_s,
               CASE WHEN {hit} THEN 'Malicious' WHEN {usable} THEN r.label_connlog
                    WHEN {hitH} THEN 'Benign' END AS label_corrected,
               CASE WHEN {hit1} THEN 'PartOfAHorizontalPortScan'
                    -- R2: TCP = escaneo; UDP (p. ej. P2P de Hide and Seek) = malicioso sin familia L2 verificable
                    WHEN {hit2} THEN CASE WHEN r.proto = 6 THEN 'PartOfAHorizontalPortScan' ELSE '-' END
                    WHEN {usable} THEN {det_fix}
                    WHEN {hitH} THEN 'Benign' END AS detailed_corrected,
               CASE WHEN {hit1} THEN 'R1' WHEN {hit2} THEN 'R2' WHEN {usable} THEN 'connlog'
                    WHEN {hitH} THEN 'H1' END AS correction_rule,
               CASE WHEN {hit1} THEN {r1_reason}
                    WHEN {hit2} THEN {r2_reason}
                    WHEN {hitH} THEN 'H1: honeypot sin conexion en conn.log.labeled; benigno por escenario (IoT-23)'
                    WHEN r.match_status = 'unmatched' THEN 'sin coincidencia en conn.log.labeled; sin etiqueta'
                    WHEN r.match_status = 'conflict' THEN 'conexiones candidatas con etiquetas distintas; sin etiqueta'
                    WHEN r.label_connlog = '-' THEN 'la conexion no trae etiqueta en conn.log.labeled'
                    WHEN r.label_connlog IS DISTINCT FROM r.label_orig THEN 'conn.log.labeled difiere de la etiqueta original'
                    ELSE 'conn.log.labeled confirma la etiqueta original' END AS correction_reason,
               r.n_candidates, r.n_rows
        FROM r {fan_join}""")
    tmp = str(out) + ".tmp"
    con.execute(f"COPY o TO {q(tmp)} (FORMAT parquet, COMPRESSION zstd)")
    os.replace(tmp, out)

    def dist(cols: str, limit: int = 60) -> list:
        cur = con.execute(f"""SELECT {cols}, count(*) AS n_obs, sum(n_rows) AS n_rows FROM o
                              GROUP BY ALL ORDER BY n_rows DESC LIMIT {limit}""")
        names = [d[0] for d in cur.description]
        return [dict(zip(names, row)) for row in cur.fetchall()]

    tot, tot_rows, n_hash = con.execute("SELECT count(*), sum(n_rows), count(DISTINCT obs_hash) FROM o").fetchone()
    status = {d["match_status"]: d for d in dist("match_status")}
    meta = {"source_file": src, "capture": cap["capture"], "params": params, "params_hash": ph,
            "output": str(out), "mapping_status": entry.get("status"), "reviewed": bool(entry.get("reviewed")),
            "sample_match_rate": entry.get("sample_match_rate"),
            "n_obs": tot, "n_rows": tot_rows, "n_obs_hash": n_hash,
            "obs_hash_unique": tot == n_hash,
            "match_status": status,
            "match_rate": round(status.get("matched", {}).get("n_rows", 0) / max(tot_rows or 0, 1), 6),
            "conflict_rate": round(status.get("conflict", {}).get("n_rows", 0) / max(tot_rows or 0, 1), 6),
            "labels_orig": dist("label_orig, detailed_orig"),
            "labels_connlog": dist("match_status, label_connlog, detailed_connlog"),
            "labels_corrected": dist("label_corrected, detailed_corrected, correction_rule"),
            "transitions": dist("label_orig, detailed_orig, match_status, label_corrected, detailed_corrected", 120),
            "conflicts_by_orig": con.execute(
                "SELECT label_orig, detailed_orig, sum(n_rows) FROM o WHERE match_status = 'conflict' "
                "GROUP BY ALL ORDER BY 3 DESC LIMIT 30").fetchall(),
            "unmatched_by_proto": con.execute(
                "SELECT proto, sum(n_rows) FROM r WHERE match_status = 'unmatched' GROUP BY 1 ORDER BY 2 DESC LIMIT 10").fetchall(),
            "r1_note": r1_note, "diag": None}
    diag_ip = ip or connlog.ip_from_name(src)
    if diag_ip:
        cur = con.execute(f"""
            SELECT label_orig, match_status, label_connlog, detailed_connlog, conn_state,
                   count(*) AS n_obs, sum(n_rows) AS n_rows, count(DISTINCT dst_ip) AS n_dst_ips
            FROM r WHERE src_ip = {lit(diag_ip)} AND dst_port = {int(args.diag_port)} AND proto = 6
            GROUP BY ALL ORDER BY n_rows DESC LIMIT 100""")
        names = [d[0] for d in cur.description]
        meta["diag"] = {"src_ip": diag_ip, "dst_port": int(args.diag_port), "proto": 6,
                        "rows": [dict(zip(names, row)) for row in cur.fetchall()]}
    con.execute("DROP TABLE r; DROP TABLE o")
    meta["elapsed_s"] = round(time.time() - t_start, 1)
    write_json(meta_path, meta)
    log(f"  coincidencia {meta['match_rate']:.4f}, conflictos {meta['conflict_rate']:.4f}, "
        f"{tot:,} observaciones, {meta['elapsed_s']} s")
    if not meta["obs_hash_unique"]:
        log(f"  aviso: obs_hash no es unico en la salida ({tot:,} filas, {n_hash:,} hashes); "
            f"unir a la caché por obs_hash + label_orig + detailed_orig")
    return meta


def cmd_relabel(args) -> None:
    mp = read_json(args.mapping)
    if not mp:
        raise SystemExit("falta mapping.json; ejecutar antes el subcomando map")
    caps = load_captures(args)
    guard.safe_mkdir(args.out_dir)
    con = connect(args)
    for src in list_sources(args):
        e = mp["sources"].get(src)
        if not e:
            log(f"relabel {src}: no esta en mapping.json; omitido")
            continue
        if not e.get("relabel") or not e.get("capture"):
            log(f"relabel {src}: {e.get('status')}; no se reetiqueta")
            continue
        if e.get("status") != "confirmed" and not e.get("reviewed") and not args.allow_needs_review:
            log(f"relabel {src}: mapeo {e.get('status')} sin revisar; poner \"reviewed\": true en "
                f"mapping.json o usar --allow-needs-review")
            continue
        if e["capture"] not in caps:
            log(f"relabel {src}: la captura {e['capture']} no esta parseada; omitido")
            continue
        relabel_one(con, src, e, caps[e["capture"]], args)


# ── report ───────────────────────────────────────────────────────────────────

def diagnose(con, caps: dict, metas: list[dict], args) -> dict:
    """Caso 35-1: salientes S0 al puerto 23 desde el host infectado, contados por
    la etiqueta del conn.log.labeled (sin pasar por el cruce)."""
    d = {"capture": args.diag_capture, "src_ip": args.diag_ip, "dst_port": args.diag_port,
         "conn_state": "S0", "connlog": None, "cross": [], "verdict": None}
    cap = caps.get(args.diag_capture)
    if not cap:
        d["verdict"] = "captura no parseada todavia; no hay diagnostico"
        return d
    cur = con.execute(f"""
        SELECT label, detailed_label, count(*) AS n, count(DISTINCT resp_h) AS n_dst_ips
        FROM read_parquet({q(cap['parquet'])})
        WHERE orig_h = {lit(args.diag_ip)} AND resp_p = {int(args.diag_port)} AND proto = 6 AND conn_state = 'S0'
        GROUP BY ALL ORDER BY n DESC""")
    names = [x[0] for x in cur.description]
    d["connlog"] = [dict(zip(names, r)) for r in cur.fetchall()]
    d["cross"] = [{"source_file": m["source_file"], **m["diag"]} for m in metas
                  if m["capture"] == args.diag_capture and m.get("diag")]
    tot = sum(r["n"] for r in d["connlog"])
    ben = sum(r["n"] for r in d["connlog"] if r["label"] == "Benign")
    if tot == 0:
        d["verdict"] = "el conn.log.labeled no contiene conexiones con ese patron"
    else:
        d["verdict"] = (f"el conn.log.labeled original etiqueta Benign {ben:,} de {tot:,} conexiones "
                        f"({ben / tot:.1%}) con ese patron. "
                        + ("El Benign viene del etiquetado original, no del cruce."
                           if ben / tot >= 0.5 else
                           "El etiquetado original las da mayoritariamente por maliciosas: "
                           "el Benign de los CSV lo introdujo el cruce antiguo."))
    return d


def cmd_report(args) -> None:
    mp = read_json(args.mapping, {"sources": {}})
    metas = [read_json(p) for p in sorted(Path(args.out_dir).glob("*.meta.json"))]
    if args.only:
        metas = [m for m in metas if m["source_file"] in args.only]
    caps = load_captures(args)
    con = connect(args)
    rep = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "mapping": {s: {k: e.get(k) for k in ("status", "capture", "clock_offset_s", "sample_match_rate",
                                                 "relabel", "reviewed", "subset_of_capture", "infected_ip", "notes")}
                       for s, e in mp["sources"].items()},
           "sources": metas, "diagnostic_35_1": diagnose(con, caps, metas, args)}
    out_dir = guard.safe_mkdir(args.report_dir)
    write_json(out_dir / "report.json", rep)

    L = ["# Reetiquetado de IoT-23 con conn.log.labeled", "", f"Generado: {rep['generated']}", "",
         "## Resumen por CSV", "",
         "| CSV | Captura | Mapeo | Desfase (s) | Filas | Coincidencia | Conflictos | Sin coincidencia |",
         "|---|---|---|---:|---:|---:|---:|---:|"]
    for m in metas:
        un = m["match_status"].get("unmatched", {}).get("n_rows", 0) / max(m["n_rows"] or 0, 1)
        L.append(f"| {m['source_file']} | {m['capture']} | {m['mapping_status']} | "
                 f"{m['params']['clock_offset_s']:+.0f} | {m['n_rows']:,} | {m['match_rate']:.2%} | "
                 f"{m['conflict_rate']:.2%} | {un:.2%} |")
    pend = [(s, e) for s, e in rep["mapping"].items() if s not in {m["source_file"] for m in metas}]
    if pend:
        L += ["", "## CSV sin reetiquetar", "", "| CSV | Estado | Captura | Subconjunto de |", "|---|---|---|---|"]
        L += [f"| {s} | {e['status']} | {e['capture'] or '-'} | {e.get('subset_of_capture') or '-'} |" for s, e in pend]
    for m in metas:
        L += ["", f"## {m['source_file']}", "",
              f"Captura `{m['capture']}`; desfase {m['params']['clock_offset_s']:+.0f} s; tolerancia "
              f"{m['params']['tolerance_s']} s; R1: {m['params']['r1'] or 'desactivada'}"
              + (f" ({m['r1_note']})" if m.get("r1_note") else "") + ".", "",
              "| Etiqueta original | Estado | Etiqueta corregida | Filas |", "|---|---|---|---:|"]
        for t in m["transitions"][:40]:
            L.append(f"| {t['label_orig']} / {t['detailed_orig']} | {t['match_status']} | "
                     f"{t['label_corrected'] or '(sin etiqueta)'} / {t['detailed_corrected'] or '-'} | {t['n_rows']:,} |")
    d = rep["diagnostic_35_1"]
    L += ["", "## Diagnóstico de la captura 35-1", "",
          f"Conexiones TCP salientes de {d['src_ip']} al puerto {d['dst_port']} con `conn_state = S0` en "
          f"`{d['capture']}`, según el `conn.log.labeled` original:", ""]
    if d["connlog"]:
        L += ["| label | detailed-label | Conexiones | IP de destino |", "|---|---|---:|---:|"]
        L += [f"| {r['label']} | {r['detailed_label']} | {r['n']:,} | {r['n_dst_ips']:,} |" for r in d["connlog"]]
    L += ["", f"**Veredicto:** {d['verdict']}"]
    for c in d["cross"]:
        L += ["", f"Flujos del CSV `{c['source_file']}` con origen {c['src_ip']} y puerto de destino {c['dst_port']}:", "",
              "| Etiqueta del CSV | Estado | label conn.log | detailed | conn_state | Filas | IP destino |",
              "|---|---|---|---|---|---:|---:|"]
        L += [f"| {r['label_orig']} | {r['match_status']} | {r['label_connlog'] or '-'} | "
              f"{r['detailed_connlog'] or '-'} | {r['conn_state'] or '-'} | {r['n_rows']:,} | {r['n_dst_ips']:,} |"
              for r in c["rows"][:30]]
    guard.safe_write_text(out_dir / "report.md", "\n".join(L) + "\n")
    log(f"informe en {out_dir}/report.json y report.md")


# ── CLI ──────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    a = common.add_argument
    a("--only", action="append", metavar="SOURCE_FILE", help="limitar a este CSV (repetible); piloto")
    a("--force", action="store_true", help="rehacer aunque ya exista la salida")
    a("--raw-root", default=str(RAW_ROOT))
    a("--rows-dir", default=str(ROWS_DIR))
    a("--conn-dir", default=str(CONN_DIR))
    a("--out-dir", default=str(OUT_DIR))
    a("--report-dir", default=str(REPORT_DIR))
    a("--tmp-dir", default=str(TMP_DIR))
    a("--mapping", default=None, help="por defecto <conn-dir>/mapping.json")
    a("--memory-limit", default="6GB")
    a("--threads", type=int, default=4)
    a("--tolerance", type=float, default=2.0, help="tolerancia temporal del cruce, en s")
    a("--ts-resolution", type=float, default=1.0,
      help="resolucion del Timestamp del CSV, en s; alarga el intervalo del flujo")
    a("--diag-port", type=int, default=23)
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("parse", parents=[common], help="conn.log.labeled -> Parquet por captura")
    sp.add_argument("--capture", action="append", help="solo capturas cuyo nombre contenga este texto")
    sp.add_argument("--batch-rows", type=int, default=500_000)
    sp.set_defaults(fn=cmd_parse)
    sm = sub.add_parser("map", parents=[common], help="mapeo CSV <-> captura y desfase de reloj")
    sm.add_argument("--sample-rows", type=int, default=20_000)
    sm.add_argument("--seed", type=int, default=42)
    sm.add_argument("--offsets-h", type=float, nargs="+", default=DEFAULT_OFFSETS_H,
                    help="desfases candidatos en horas (se suman al Timestamp del CSV)")
    sm.add_argument("--max-candidates", type=int, default=3, help="candidatas por tiempo/IP a confirmar")
    sm.add_argument("--min-rate", type=float, default=0.5, help="tasa minima de la muestra para confirmar")
    sm.set_defaults(fn=cmd_map)
    sr = sub.add_parser("relabel", parents=[common], help="cruce con DuckDB y salida por CSV")
    sr.add_argument("--clock-offset", type=float, default=None, help="forzar el desfase (s) en vez del de mapping.json")
    sr.add_argument("--allow-needs-review", action="store_true")
    sr.add_argument("--rules", nargs="*", default=[], choices=["R1", "R2", "H1"], help="reglas de correccion a activar")
    sr.add_argument("--r1-states", nargs="+", default=list(connlog.SCAN_CONN_STATES))
    sr.add_argument("--r1-protos", nargs="+", type=int, default=[6])
    sr.add_argument("--r1-min-ips", type=int, default=100, help="N: IP de destino distintas en la ventana")
    sr.add_argument("--r1-window", type=float, default=300.0, help="T: ventana fija, en s")
    sr.add_argument("--r2-protos", nargs="+", type=int, default=[6, 17],
                    help="protocolos de R2 (abanico por host sin mirar el puerto)")
    sr.set_defaults(fn=cmd_relabel)
    so = sub.add_parser("report", parents=[common], help="informe JSON y Markdown")
    so.add_argument("--diag-capture", default="CTU-IoT-Malware-Capture-35-1")
    so.add_argument("--diag-ip", default="192.168.1.196")
    so.set_defaults(fn=cmd_report)
    return p


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    if args.mapping is None:
        args.mapping = str(Path(args.conn_dir) / "mapping.json")
    args.fn(args)


if __name__ == "__main__":
    main()

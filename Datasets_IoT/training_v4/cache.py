"""
Caché Parquet v4: un Parquet por CSV, a nivel de fila.

Cada CSV se lee completo, se normaliza a su esquema canónico (alias fundidos), se le
aplica el post-proceso v4-a según la semántica declarada de su extractor y se escribe
con un esquema Arrow EXPLÍCITO e idéntico para todos los archivos. Nada se concatena
antes de normalizar: la unión de fuentes solo ocurre después, sobre Parquet canónico.

Es reanudable: un archivo ya escrito (Parquet + `.stats.json`) se salta.

Huellas por fila
----------------
`obs_hash`   identidad de la observación: dataset + Flow ID + IPs + puertos + Timestamp
             + 77 base crudas. Sin etiquetas. Detecta la misma observación exportada dos veces.
`raw_hash`   las 77 base crudas en float64 (equivale al `drop_duplicates` de v2).
`feat_hash`  el vector que ve el modelo: características v4-a en float32.
Son `hash()` de DuckDB (64 bits); la versión de duckdb está fijada en requirements_v4.txt.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from . import grouping, guard, schema, sources, taxonomy

ROWS_DIR = "rows"
META_COLUMNS = (
    ("dataset", pa.string()), ("source_file", pa.string()),
    ("src_ip", pa.string()), ("src_port", pa.int32()),
    ("dst_ip", pa.string()), ("dst_port", pa.int32()),
    ("ts", pa.timestamp("us")),
    ("label_raw", pa.string()), ("detailed_raw", pa.string()),
    ("l1", pa.int8()), ("l2_family", pa.string()), ("l2_fine", pa.string()),
    ("group_id", pa.string()), ("capture_id", pa.string()),
    ("obs_hash", pa.uint64()), ("raw_hash", pa.uint64()), ("feat_hash", pa.uint64()),
)


def expected_arrow_schema(contract: schema.Contract) -> pa.Schema:
    fields = [pa.field(n, t) for n, t in META_COLUMNS]
    for c in contract.stored_features:
        fields.append(pa.field(c, pa.int16() if c in contract.categorical else pa.float32()))
    return pa.schema(fields)


def connect(tmp_dir: Path, threads: int = 6, memory_limit: str = "4GB") -> duckdb.DuckDBPyConnection:
    tmp = guard.safe_mkdir(tmp_dir)
    con = duckdb.connect()
    con.execute(f"SET threads={int(threads)}")
    con.execute(f"SET memory_limit='{memory_limit}'")
    con.execute(f"SET temp_directory='{tmp}'")
    con.execute("SET preserve_insertion_order=false")
    return con


def _sq(s: str) -> str:
    return s.replace("'", "''")


def _read_csv(path: str) -> str:
    return f"read_csv('{_sq(path)}', all_varchar=true, header=true, delim=',', quote='\"')"


def csv_header(con, path: str, relation: str | None = None) -> list[str]:
    return [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM {relation or _read_csv(path)}").fetchall()]


def fingerprint(con, path: str, header: list[str], sample_rows: int = 200_000,
                relation: str | None = None) -> dict:
    """Huella de la semántica del extractor, medida sobre las primeras filas CRUDAS del CSV.

    `relation`: vista o subconsulta que sustituye a la lectura directa del CSV (validación
    externa: CSV con columnas renombradas o filas excluidas)."""
    norm = schema.sql_normalize(header)
    q = f"""
    WITH n AS (SELECT {norm} FROM (SELECT * FROM {relation or _read_csv(path)} LIMIT {int(sample_rows)}))
    SELECT count(*) AS n_sample,
      avg(CASE WHEN "Tot Fwd Pkts"=2 AND "Fwd Pkt Len Max">"Fwd Pkt Len Min"
               THEN "Fwd Pkt Len Std"/("Fwd Pkt Len Max"-"Fwd Pkt Len Min") END) AS std_ratio_n2,
      sum(("Tot Fwd Pkts"=2 AND "Fwd Pkt Len Max">"Fwd Pkt Len Min")::INT) AS std_ratio_support,
      avg(CASE WHEN "Protocol"=6 THEN ("Fwd Pkt Len Min"=0)::INT END) AS tcp_fwd_len_min_zero,
      avg(("Flow Duration"=0)::INT) AS zero_duration,
      max(CASE WHEN "Flow Duration"=0 THEN "Flow Pkts/s" END) AS max_pkts_s_zero_duration,
      avg(("Fwd Byts/b Avg"<>0 OR "Bwd Byts/b Avg"<>0)::INT) AS bulk_nonzero,
      avg(("Subflow Fwd Pkts"="Tot Fwd Pkts" AND "Subflow Fwd Byts"="TotLen Fwd Pkts")::INT) AS subflow_equals_totals,
      avg(CASE WHEN "Protocol"<>6 THEN ("Init Fwd Win Byts"=-1)::INT END) AS non_tcp_init_win_minus1
    FROM n"""
    row = con.execute(q).fetchone()
    cols = [d[0] for d in con.description]
    fp = {k: (None if v is None else float(v)) for k, v in zip(cols, row)}
    r = fp["std_ratio_n2"]
    if r is None or fp["std_ratio_support"] < 20:
        fp["measured_extractor"] = "indeterminado"
    elif abs(r - 0.5) < 0.02:
        fp["measured_extractor"] = schema.EXTRACTOR_PYTHON
    elif abs(r - 0.70711) < 0.02:
        fp["measured_extractor"] = schema.EXTRACTOR_JAVA
    else:
        fp["measured_extractor"] = "desconocido"
    return fp


def build_select(header: list[str], src: sources.Source, stem: str, path: str,
                 contract: schema.Contract, boundaries: list[str] | None,
                 relation: str | None = None) -> str:
    """SQL completo CSV -> filas canónicas v4-a. Público para poder probarlo.

    `relation`: vista o subconsulta que sustituye a la lectura directa de `path`."""
    m = schema.resolve_header(header)
    q = schema._q
    ident = {k: q(m[k][0]) for k in schema.IDENTIFIER_COLUMNS + schema.TARGET_COLUMNS}
    norm = schema.sql_normalize(header)
    post = schema.sql_postprocess(src.extractor)
    raw77 = ", ".join(q(c) for c in schema.BASE_COLUMNS_77)
    post_cols = []
    for c in contract.stored_features:
        if c in contract.categorical:
            post_cols.append(f"COALESCE(TRY_CAST({post[c]} AS SMALLINT), {schema.PROTOCOL_SENTINEL})::SMALLINT AS {q(c)}")
        else:
            post_cols.append(f"TRY_CAST({post[c]} AS FLOAT) AS {q(c)}")
    feat_list = ", ".join(q(c) for c in contract.stored_features)
    gid = grouping.sql_group_id(src.name, stem, src.grouping, src.window_minutes, boundaries)
    cap = grouping.sql_capture_id(src.name, stem, src.grouping, "group_id")
    inv = ", ".join(f"'{v}'" for v in sorted(taxonomy.INVALID_LABELS))
    ben = ", ".join(f"'{v}'" for v in sorted(taxonomy.BENIGN_LABELS))
    mal = ", ".join(f"'{v}'" for v in sorted(taxonomy.MALICIOUS_LABELS))
    B, X, I = taxonomy.BENIGN, taxonomy.EXCLUDE_L2, taxonomy.INVALID
    return f"""
WITH raw AS (SELECT * FROM {relation or _read_csv(path)}),
n AS (
  SELECT {ident['Flow ID']} AS flow_id, trim({ident['Src IP']}) AS src_ip,
         TRY_CAST({ident['Src Port']} AS INTEGER) AS src_port, trim({ident['Dst IP']}) AS dst_ip,
         TRY_CAST({ident['Dst Port']} AS INTEGER) AS dst_port, {ident['Timestamp']} AS ts_raw,
         {grouping.sql_timestamp(ident['Timestamp'])} AS ts,
         COALESCE(trim({ident['Label']}), '') AS label_raw,
         COALESCE(trim({ident['Detailed_Label']}), '-') AS detailed_raw,
  {norm}
  FROM raw),
p AS (
  SELECT src_ip, src_port, dst_ip, dst_port, ts, label_raw, detailed_raw,
         hash('{_sq(src.name)}', flow_id, src_ip, src_port, dst_ip, dst_port, ts_raw, {raw77}) AS obs_hash,
         hash({raw77}) AS raw_hash,
         CASE WHEN lower(label_raw) IN ({inv}) THEN -1 WHEN lower(label_raw) IN ({ben}) THEN 0
              WHEN lower(label_raw) IN ({mal}) THEN 1 END AS l1raw,
         {", ".join(post_cols)}
  FROM n),
g AS (SELECT p.*, {gid} AS group_id FROM p)
SELECT '{_sq(src.name)}' AS dataset, '{_sq(stem)}' AS source_file,
       src_ip, src_port, dst_ip, dst_port, ts, label_raw, detailed_raw,
       CAST(CASE WHEN l1raw IS NULL OR t.family IS NULL THEN NULL
            WHEN l1raw = -1 THEN -1
            WHEN l1raw = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN 0 ELSE -1 END)
            ELSE (CASE WHEN t.family = '{B}' THEN -1 ELSE 1 END) END AS TINYINT) AS l1,
       CASE WHEN l1raw IS NULL OR t.family IS NULL THEN NULL
            WHEN l1raw = -1 THEN '{I}'
            WHEN l1raw = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN '{B}' ELSE '{I}' END)
            ELSE (CASE WHEN t.family = '{B}' THEN '{I}' ELSE t.family END) END AS l2_family,
       CASE WHEN l1raw IS NULL OR t.family IS NULL THEN NULL
            WHEN l1raw = -1 THEN '{I}'
            WHEN l1raw = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN '{B}' ELSE '{I}' END)
            ELSE (CASE WHEN t.family = '{B}' THEN '{I}' ELSE t.fine END) END AS l2_fine,
       group_id, {cap} AS capture_id,
       obs_hash, raw_hash, hash({feat_list}) AS feat_hash,
       {feat_list}
FROM g LEFT JOIN taxonomy_v4 t ON t.raw = g.detailed_raw"""


def register_taxonomy(con) -> None:
    con.execute("CREATE OR REPLACE TEMP TABLE taxonomy_v4(raw VARCHAR, family VARCHAR, fine VARCHAR)")
    con.executemany("INSERT INTO taxonomy_v4 VALUES (?, ?, ?)", taxonomy.taxonomy_rows())


def file_stats(con, parquet: str, contract: schema.Contract) -> dict:
    p = _sq(parquet)
    one = con.execute(f"""SELECT count(*), count(DISTINCT obs_hash), count(DISTINCT raw_hash),
        count(DISTINCT feat_hash), sum((ts IS NULL)::INT), count(DISTINCT group_id),
        sum((label_raw IN ('-', ''))::INT), min(ts), max(ts) FROM '{p}'""").fetchone()
    labels = con.execute(f"""SELECT label_raw, detailed_raw, l1, l2_family, l2_fine, count(*) AS n,
        count(DISTINCT feat_hash) AS n_unique FROM '{p}' GROUP BY ALL ORDER BY n DESC""").fetchall()
    aggs = ", ".join(f'min("{c}"), max("{c}"), sum(("{c}" IS NULL)::INT)' for c in contract.stored_features)
    mm = con.execute(f"SELECT {aggs} FROM '{p}'").fetchone()
    cols = {c: {"min": None if mm[3 * i] is None else float(mm[3 * i]),
                "max": None if mm[3 * i + 1] is None else float(mm[3 * i + 1]),
                "nulls": int(mm[3 * i + 2] or 0)}
            for i, c in enumerate(contract.stored_features)}
    return {
        "n_rows": int(one[0]), "n_unique_obs": int(one[1]), "n_unique_raw77": int(one[2]),
        "n_unique_feat": int(one[3]), "n_ts_null": int(one[4] or 0), "n_groups": int(one[5]),
        "n_label_dash": int(one[6] or 0),
        "ts_min": str(one[7]) if one[7] else None, "ts_max": str(one[8]) if one[8] else None,
        "labels": [{"label_raw": r[0], "detailed_raw": r[1], "l1": r[2], "l2_family": r[3],
                    "l2_fine": r[4], "n": int(r[5]), "n_unique_feat": int(r[6])} for r in labels],
        "columns": cols,
    }


def build_one(con, entry: dict, out_root: Path, contract: schema.Contract,
              boundaries: list[str] | None = None, force: bool = False) -> dict:
    src = sources.SOURCES[entry["dataset"]] if "source" not in entry else entry["source"]
    out_dir = guard.safe_mkdir(Path(out_root) / ROWS_DIR / src.name)
    out = guard.assert_writable(out_dir / f"{entry['stem']}.parquet")
    stats_path = guard.assert_writable(out_dir / f"{entry['stem']}.stats.json")
    if out.exists() and stats_path.exists() and not force:
        return json.loads(stats_path.read_text())
    guard.assert_training_readable(entry["path"])
    t0 = time.time()
    header = csv_header(con, entry["path"])
    fp = fingerprint(con, entry["path"], header)
    if fp["measured_extractor"] in schema.EXTRACTOR_SEMANTICS and fp["measured_extractor"] != src.extractor:
        raise schema.SchemaError(
            f"{entry['stem']}: extractor declarado {src.extractor} pero la huella mide "
            f"{fp['measured_extractor']} (std_ratio_n2={fp['std_ratio_n2']}).", fp)
    sql = build_select(header, src, entry["stem"], entry["path"], contract, boundaries)
    tmp = guard.assert_writable(out_dir / f".{entry['stem']}.tmp.parquet")
    if tmp.exists():
        tmp.unlink()
    con.execute(f"COPY ({sql}) TO '{_sq(str(tmp))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 122880)")
    unknown = con.execute(f"""SELECT DISTINCT 'Label=' || label_raw || ' / Detailed_Label=' || detailed_raw
                              FROM '{_sq(str(tmp))}' WHERE l1 IS NULL OR l2_family IS NULL""").fetchall()
    if unknown:
        tmp.unlink()
        raise taxonomy.TaxonomyError({u[0] for u in unknown})
    got = pq.read_schema(tmp)
    want = expected_arrow_schema(contract)
    if not got.equals(want, check_metadata=False):
        diff = [(f.name, str(f.type), str(want.field(f.name).type) if f.name in want.names else None)
                for f in got if f.name not in want.names or f.type != want.field(f.name).type]
        tmp.unlink()
        raise schema.SchemaError(f"{entry['stem']}: el Parquet no cumple el esquema explícito.", {"diff": diff})
    stats = file_stats(con, str(tmp), contract)
    stats.update({
        "dataset": src.name, "source_file": entry["stem"], "csv_path": entry["path"],
        "csv_size_bytes": entry.get("size_bytes"), "contract": contract.name,
        "extractor_declared": src.extractor, "fingerprint": fp,
        "extra_columns": sorted(set(h.strip() for h in header)
                                - set(schema.BASE_COLUMNS_77) - set(schema.ALIAS_TO_CANONICAL)
                                - set(schema.IDENTIFIER_COLUMNS) - set(schema.TARGET_COLUMNS)),
        "parquet_size_bytes": tmp.stat().st_size, "seconds": round(time.time() - t0, 1),
    })
    os.replace(tmp, out)
    guard.safe_write_text(stats_path, json.dumps(stats, indent=1, ensure_ascii=False))
    return stats


def build_all(out_root: Path, contract_name: str = schema.DEFAULT_CONTRACT,
              data_root: Path | None = None, threads: int = 6, memory_limit: str = "4GB",
              strict: bool = True, log=print) -> list[dict]:
    """Lee los 123 CSV (todos). Devuelve las estadísticas por archivo."""
    contract = schema.get_contract(contract_name)
    out_root = guard.safe_mkdir(out_root)
    entries = sources.discover(data_root, strict=strict)
    con = connect(out_root / "tmp", threads, memory_limit)
    register_taxonomy(con)
    bounds: dict[str, list[str]] = {}
    all_stats = []
    for i, e in enumerate(sorted(entries, key=lambda e: e["size_bytes"])):
        src = sources.SOURCES[e["dataset"]]
        b = None
        if src.grouping == "session_window":
            bpath = guard.assert_writable(out_root / ROWS_DIR / f"{src.name}.{e['stem']}.sessions.json")
            if bpath.exists():
                b = json.loads(bpath.read_text())
            else:
                b = [r[0] for r in con.execute(
                    grouping.sql_session_boundaries(e["path"], src.session_gap_seconds)).fetchall()]
                guard.safe_write_text(bpath, json.dumps(b))
            bounds[e["stem"]] = b
        st = build_one(con, e, out_root, contract, b)
        all_stats.append(st)
        log(f"[cache {i + 1}/{len(entries)}] {e['dataset']}/{e['stem']}: {st['n_rows']:,} filas, "
            f"{st['n_unique_feat']:,} únicos, {st['seconds']} s, RSS {guard.rss_gib():.2f} GiB")
    return all_stats


def load_stats(out_root: Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted((Path(out_root) / ROWS_DIR).glob("*/*.stats.json"))]


def rows_glob(out_root: Path, datasets: list[str] | None = None) -> list[str]:
    root = Path(out_root) / ROWS_DIR
    ds = datasets or sorted(p.name for p in root.iterdir() if p.is_dir())
    return [str(root / d / "*.parquet") for d in ds]

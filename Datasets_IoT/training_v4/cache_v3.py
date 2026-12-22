"""
Caché de filas de v4-b: salida de extractor_v4 + etiquetas corregidas -> el mismo esquema
de filas que `cache.py`, para que uniq, split, muestreo y entrenamiento no cambien.

  IoT-23      cache_v4/extract_v3/IoT-23/<captura>/<pcap>.parquet
              + cache_v4/relabel_iot23_v3/<pcap>.parquet (unión por obs_hash)
  CICIoT2023  cache_v4/extract_v3/CICIoT2023/<clase>/<pcap>.parquet
              + cache_v4/labels_ciciot2023/<pcap>.parquet (unión por número de fila)
  CIC-UNSW-NB15  CSV de CICFlowMeter Java: se reutilizan las filas de la caché v4-a
              (mismas 68 características guardadas y mismo post-proceso Java).

Reglas:
- Solo se aceptan salidas de cicflow_base_v3 sin la regla de SYN: contrato 3.1.0, o 3.0.0
  con `--no-syn-split`, o 3.0.0 con la regla activa pero sin ningún cierre `syn_reuse`
  (salida idéntica). El archivo debe haberse leído entero.
- Los flujos sin etiqueta corregida (fondo, tráfico propio del atacante, sin cruce con
  conn.log, conflicto) no se escriben; se cuentan en las estadísticas.
- La semántica se comprueba por archivo: tasas 0 con duración 0, ventana inicial -1
  cuando no aplica y desviación muestral (razón 0,7071 con dos paquetes).
- Grupos: IoT-23 = captura (carpeta, no PCAP: la 7-1 tiene 6 PCAP y la 4-1 tiene 2);
  CICIoT2023 = PCAP + ventana de 5 min, como en v4-a.

Uso: `python -m training_v4.run_pipeline cache-v4b --cache-root cache_v4/v4b`.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pyarrow.parquet as pq

from . import cache, grouping, guard, schema, taxonomy
from .iot23_v3 import obs_hash_sql

CICIOT, IOT23, UNSW = "CICIoT2023", "IoT-23", "CIC-UNSW-NB15"
#: Validación externa con el extractor v4 (`externa_edge`); misma vía que CICIoT2023.
EDGE = "Edge-IIoTset"
#: Capturas propias (solo validación externa, `externa propias-rows`): misma vía que Edge-IIoTset.
GOTHAM, HOGARES = "GothAM", "Capturas_IoT_Real"
EXTRACT_DIR = guard.CACHE_ROOT / "extract_v3"
IOT23_LABELS = guard.CACHE_ROOT / "relabel_iot23_v3"
CICIOT_LABELS = guard.CACHE_ROOT / "labels_ciciot2023"
V4A_ROWS = guard.CACHE_ROOT / cache.ROWS_DIR
V4B_CONTRACT = "cicflow_v4b"

#: Parámetros de cicflow_base_v3 que v4-b exige (los de 3.1.0).
REQUIRED_PARAMS = {"idle_timeout_s": 120.0, "active_timeout_s": 1800.0, "tcp_close": True,
                   "tcp_close_linger_s": 1.0, "activity_timeout_s": 5.0, "ddof": 1,
                   "zero_duration_rates": "zero"}


class V3CacheError(RuntimeError):
    pass


def check_extract_meta(meta: dict, path: str) -> dict:
    """Acepta solo cicflow_base_v3 sin la regla de SYN (o con ella pero sin efecto) y leído entero."""
    if meta.get("contract") != "cicflow_base_v3":
        raise V3CacheError(f"{path}: contrato {meta.get('contract')!r}, se espera cicflow_base_v3")
    prm = meta["params"]
    bad = {k: prm.get(k) for k, v in REQUIRED_PARAMS.items() if prm.get(k) != v}
    if bad:
        raise V3CacheError(f"{path}: parámetros distintos de cicflow_base_v3 3.1.0: {bad}")
    syn_reuse = meta["flows"]["close_reasons"].get("syn_reuse", 0)
    if prm.get("split_on_new_syn") and syn_reuse:
        raise V3CacheError(f"{path}: extraído con la regla de SYN y {syn_reuse} cierres syn_reuse; reextraer")
    if not meta["capture"].get("read_whole_file"):
        raise V3CacheError(f"{path}: el PCAP no se leyó entero")
    equiv = ("3.1.0" if meta["contract_version"] == "3.1.0" else
             "3.0.0 sin regla de SYN" if not prm.get("split_on_new_syn") else "3.0.0 con regla sin efecto")
    return {"contract_version": meta["contract_version"], "extractor_version": meta["extractor_version"],
            "equivalence": equiv, "pcap_sha256": meta["input"]["sha256"],
            "evictions": meta["flows"].get("evictions", 0), "syn_reuse": syn_reuse}


def semantics_check(con, parquet: str) -> dict:
    """Huella de la semántica v3 sobre el Parquet del extractor (todas las filas)."""
    r = con.execute(f"""SELECT
        max(CASE WHEN "Flow Duration" = 0 THEN greatest(abs("Flow Byts/s"), abs("Flow Pkts/s"),
                 abs("Fwd Pkts/s"), abs("Bwd Pkts/s")) END),
        count(*) FILTER (WHERE "Protocol" <> 6 AND "Init Fwd Win Byts" <> -1),
        count(*) FILTER (WHERE "Tot Bwd Pkts" = 0 AND "Init Bwd Win Byts" <> -1),
        avg(CASE WHEN "Tot Fwd Pkts" = 2 AND "Fwd Pkt Len Max" > "Fwd Pkt Len Min"
                 THEN "Fwd Pkt Len Std" / ("Fwd Pkt Len Max" - "Fwd Pkt Len Min") END),
        count(*) FILTER (WHERE "Tot Fwd Pkts" = 2 AND "Fwd Pkt Len Max" > "Fwd Pkt Len Min"),
        count(*) FILTER (WHERE is_single_packet <> (("Tot Fwd Pkts" + "Tot Bwd Pkts") <= 1)::INT)
        FROM read_parquet('{cache._sq(parquet)}')""").fetchone()
    fp = {"max_rate_zero_duration": float(r[0] or 0.0), "init_fwd_not_minus1_non_tcp": int(r[1]),
          "init_bwd_not_minus1_no_bwd": int(r[2]), "std_ratio_n2": None if r[3] is None else float(r[3]),
          "std_ratio_support": int(r[4]), "single_packet_mismatch": int(r[5])}
    errors = []
    if fp["max_rate_zero_duration"] != 0.0:
        errors.append("tasas distintas de 0 con duración 0")
    if fp["init_fwd_not_minus1_non_tcp"] or fp["init_bwd_not_minus1_no_bwd"]:
        errors.append("ventana inicial distinta de -1 donde no aplica")
    if fp["std_ratio_support"] >= 20 and abs(fp["std_ratio_n2"] - 0.70711) > 0.02:
        errors.append(f"desviación no muestral (razón {fp['std_ratio_n2']})")
    if fp["single_packet_mismatch"]:
        errors.append("is_single_packet incoherente")
    if errors:
        raise V3CacheError(f"{parquet}: semántica distinta de cicflow_base_v3: {errors} {fp}")
    return fp


def _taxonomy_cols(label: str, detailed: str) -> str:
    """l1, l2_family y l2_fine a partir de la etiqueta, con la misma lógica que `cache.build_select`."""
    inv = ", ".join(f"'{v}'" for v in sorted(taxonomy.INVALID_LABELS))
    ben = ", ".join(f"'{v}'" for v in sorted(taxonomy.BENIGN_LABELS))
    mal = ", ".join(f"'{v}'" for v in sorted(taxonomy.MALICIOUS_LABELS))
    B, X, I = taxonomy.BENIGN, taxonomy.EXCLUDE_L2, taxonomy.INVALID
    l1raw = (f"CASE WHEN lower({label}) IN ({inv}) THEN -1 WHEN lower({label}) IN ({ben}) THEN 0 "
             f"WHEN lower({label}) IN ({mal}) THEN 1 END")
    return f"""
       CAST(CASE WHEN ({l1raw}) IS NULL OR t.family IS NULL THEN NULL
            WHEN ({l1raw}) = -1 THEN -1
            WHEN ({l1raw}) = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN 0 ELSE -1 END)
            ELSE (CASE WHEN t.family = '{B}' THEN -1 ELSE 1 END) END AS TINYINT) AS l1,
       CASE WHEN ({l1raw}) IS NULL OR t.family IS NULL THEN NULL
            WHEN ({l1raw}) = -1 THEN '{I}'
            WHEN ({l1raw}) = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN '{B}' ELSE '{I}' END)
            ELSE (CASE WHEN t.family = '{B}' THEN '{I}' ELSE t.family END) END AS l2_family,
       CASE WHEN ({l1raw}) IS NULL OR t.family IS NULL THEN NULL
            WHEN ({l1raw}) = -1 THEN '{I}'
            WHEN ({l1raw}) = 0 THEN (CASE WHEN t.family IN ('{B}', '{X}') THEN '{B}' ELSE '{I}' END)
            ELSE (CASE WHEN t.family = '{B}' THEN '{I}' ELSE t.fine END) END AS l2_fine"""


def build_select(dataset: str, extract_parquet: str, labels_parquet: str, stem: str, capture: str,
                 contract: schema.Contract) -> str:
    """SQL completo extractor v4 + etiquetas -> filas canónicas v4-b. Público para las pruebas."""
    q = schema._q
    feats = []
    for c in contract.stored_features:
        if c in contract.categorical:
            feats.append(f"COALESCE(TRY_CAST(x.{q(c)} AS SMALLINT), {schema.PROTOCOL_SENTINEL})::SMALLINT AS {q(c)}")
        else:
            feats.append(f"CAST(CASE WHEN isfinite(CAST(x.{q(c)} AS DOUBLE)) THEN x.{q(c)} END AS FLOAT) AS {q(c)}")
    feat_list = ", ".join(q(c) for c in contract.stored_features)
    raw77 = ", ".join(f"x.{q(c)}" for c in schema.BASE_COLUMNS_77)
    if dataset == IOT23:
        gid = grouping.sql_group_id(IOT23, capture, "capture", None)
        cap = grouping.sql_capture_id(IOT23, capture, "capture", "group_id")
        join = f"JOIN read_parquet('{cache._sq(labels_parquet)}') l ON l.obs_hash = x.obs_hash"
    elif dataset in (CICIOT, EDGE, GOTHAM, HOGARES):  # un PCAP por escenario: PCAP + ventana de 5 min
        gid = grouping.sql_group_id(dataset, stem, "file_window", 5)
        cap = "group_id"
        join = f"JOIN read_parquet('{cache._sq(labels_parquet)}') l ON l.fila = x.fila"
    else:
        raise V3CacheError(f"Fuente v3 desconocida: {dataset}")
    return f"""
WITH x AS (
  SELECT *, file_row_number AS fila, {obs_hash_sql(dataset)} AS obs_hash
  FROM read_parquet('{cache._sq(extract_parquet)}', file_row_number=true)),
p AS (
  SELECT x."Src IP" AS src_ip, x."Src Port"::INTEGER AS src_port, x."Dst IP" AS dst_ip,
         x."Dst Port"::INTEGER AS dst_port, make_timestamp(x."Flow Start Us") AS ts,
         l.label_corrected AS label_raw, l.detailed_corrected AS detailed_raw,
         x.obs_hash, hash({raw77}) AS raw_hash, {", ".join(feats)}
  FROM x {join}
  WHERE l.label_corrected IS NOT NULL),
g AS (SELECT p.*, {gid} AS group_id FROM p)
SELECT '{dataset}' AS dataset, '{cache._sq(stem)}' AS source_file,
       src_ip, src_port, dst_ip, dst_port, ts, label_raw, detailed_raw, {_taxonomy_cols('label_raw', 'detailed_raw')},
       group_id, {cap} AS capture_id, obs_hash, raw_hash, hash({feat_list}) AS feat_hash, {feat_list}
FROM g LEFT JOIN taxonomy_v4 t ON t.raw = g.detailed_raw"""


def plan(datasets: list[str]) -> list[dict]:
    """Un elemento por PCAP extraído, con su archivo de etiquetas. Aborta si falta alguno."""
    out = []
    for ds, lab_dir in ((IOT23, IOT23_LABELS), (CICIOT, CICIOT_LABELS)):
        if ds not in datasets:
            continue
        files = sorted((EXTRACT_DIR / ds).glob("*/[!.]*.parquet"))
        if not files:
            raise V3CacheError(f"No hay salida del extractor para {ds} en {EXTRACT_DIR / ds}")
        for f in files:
            lab = lab_dir / f"{f.stem}.parquet"
            if not lab.exists():
                raise V3CacheError(f"{ds}/{f.stem}: falta el archivo de etiquetas {lab}")
            out.append({"dataset": ds, "stem": f.stem, "capture": f.parent.name, "extract": str(f),
                        "labels": str(lab), "size_bytes": f.stat().st_size})
    return out


def _write(con, sql: str, out_dir: Path, stem: str, contract: schema.Contract) -> tuple[Path, Path]:
    tmp = guard.assert_writable(out_dir / f".{stem}.tmp.parquet")
    if tmp.exists():
        tmp.unlink()
    con.execute(f"COPY ({sql}) TO '{cache._sq(str(tmp))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 122880)")
    unknown = con.execute(f"""SELECT DISTINCT 'Label=' || label_raw || ' / Detailed_Label=' || detailed_raw
                              FROM read_parquet('{cache._sq(str(tmp))}') WHERE l1 IS NULL OR l2_family IS NULL""").fetchall()
    if unknown:
        tmp.unlink()
        raise taxonomy.TaxonomyError({u[0] for u in unknown})
    got, want = pq.read_schema(tmp), cache.expected_arrow_schema(contract)
    if not got.equals(want, check_metadata=False):
        diff = [(f.name, str(f.type)) for f in got if f.name not in want.names or f.type != want.field(f.name).type]
        tmp.unlink()
        raise schema.SchemaError(f"{stem}: el Parquet no cumple el esquema explícito.", {"diff": diff})
    return tmp, out_dir / f"{stem}.parquet"


def is_stale(done: Path, *inputs) -> bool:
    """True si algún archivo de entrada es posterior al resultado ya escrito (p. ej. etiquetas enmendadas)."""
    t = Path(done).stat().st_mtime
    return any(Path(i).stat().st_mtime > t for i in inputs)


def build_one(con, e: dict, cache_root: Path, contract: schema.Contract, force: bool = False) -> dict:
    out_dir = guard.safe_mkdir(Path(cache_root) / cache.ROWS_DIR / e["dataset"])
    out = guard.assert_writable(out_dir / f"{e['stem']}.parquet")
    stats_path = guard.assert_writable(out_dir / f"{e['stem']}.stats.json")
    if out.exists() and stats_path.exists() and not force and not is_stale(stats_path, e["labels"], e["extract"]):
        return json.loads(stats_path.read_text())
    t0 = time.time()
    meta = json.loads(Path(e["extract"]).with_suffix(".meta.json").read_text())
    origin = check_extract_meta(meta, e["extract"])
    sem = semantics_check(con, e["extract"])
    n_extract = int(meta["flows"]["emitted"])
    n_labels = int(con.execute(f"SELECT count(*) FROM read_parquet('{cache._sq(e['labels'])}')").fetchone()[0])
    if n_labels != n_extract:
        raise V3CacheError(f"{e['stem']}: {n_labels} filas de etiquetas frente a {n_extract} flujos del extractor")
    n_kept_labels = int(con.execute(f"""SELECT count(*) FROM read_parquet('{cache._sq(e['labels'])}')
                                        WHERE label_corrected IS NOT NULL""").fetchone()[0])
    tmp, final = _write(con, build_select(e["dataset"], e["extract"], e["labels"], e["stem"], e["capture"], contract),
                        out_dir, e["stem"], contract)
    stats = cache.file_stats(con, str(tmp), contract)
    if stats["n_rows"] != n_kept_labels:
        tmp.unlink()
        raise V3CacheError(f"{e['stem']}: la unión dio {stats['n_rows']} filas y hay {n_kept_labels} etiquetas conservadas")
    stats.update({
        "dataset": e["dataset"], "source_file": e["stem"], "capture": e["capture"], "contract": contract.name,
        "extractor_declared": schema.EXTRACTOR_V4, "extract_parquet": e["extract"], "labels_parquet": e["labels"],
        "origin": origin, "semantics": sem, "n_extract_flows": n_extract,
        "n_excluded_by_labels": n_extract - n_kept_labels,
        "parquet_size_bytes": tmp.stat().st_size, "seconds": round(time.time() - t0, 1),
    })
    os.replace(tmp, final)
    guard.safe_write_text(stats_path, json.dumps(stats, indent=1, ensure_ascii=False))
    return stats


def copy_unsw(con, cache_root: Path, contract: schema.Contract, force: bool = False) -> list[dict]:
    """CIC-UNSW-NB15: mismas filas que en v4-a (mismas 68 características y post-proceso Java)."""
    v4a = schema.get_contract("cicflow_legacy_v4a")
    if v4a.stored_features != contract.stored_features or v4a.categorical != contract.categorical:
        raise V3CacheError("cicflow_v4b ya no tiene las características de v4-a: hay que reconstruir UNSW desde el CSV")
    out_dir = guard.safe_mkdir(Path(cache_root) / cache.ROWS_DIR / UNSW)
    res = []
    for src in sorted((V4A_ROWS / UNSW).glob("[!.]*.parquet")):
        out = guard.assert_writable(out_dir / src.name)
        stats_path = guard.assert_writable(out_dir / f"{src.stem}.stats.json")
        if out.exists() and stats_path.exists() and not force:
            res.append(json.loads(stats_path.read_text()))
            continue
        old = json.loads(src.with_suffix(".stats.json").read_text())
        if old.get("contract") != "cicflow_legacy_v4a":
            raise V3CacheError(f"{src}: contrato {old.get('contract')!r}")
        tmp, final = _write(con, f"SELECT * FROM read_parquet('{cache._sq(str(src))}')", out_dir, src.stem, contract)
        stats = cache.file_stats(con, str(tmp), contract)
        if stats["n_rows"] != old["n_rows"]:
            tmp.unlink()
            raise V3CacheError(f"{src}: {stats['n_rows']} filas frente a {old['n_rows']} en v4-a")
        stats.update({"dataset": UNSW, "source_file": src.stem, "contract": contract.name,
                      "extractor_declared": schema.EXTRACTOR_JAVA, "origin": {"v4a_rows": str(src),
                      "v4a_contract": "cicflow_legacy_v4a", "csv_path": old.get("csv_path"),
                      "fingerprint": old.get("fingerprint")},
                      "parquet_size_bytes": tmp.stat().st_size})
        os.replace(tmp, final)
        guard.safe_write_text(stats_path, json.dumps(stats, indent=1, ensure_ascii=False))
        res.append(stats)
    if not res:
        raise V3CacheError(f"No hay filas v4-a de {UNSW} en {V4A_ROWS / UNSW}")
    return res


def build_all(cache_root: Path, datasets: list[str] | None = None, contract_name: str = V4B_CONTRACT,
              threads: int = 6, memory_limit: str = "4GB", force: bool = False, log=print) -> list[dict]:
    datasets = datasets or [CICIOT, IOT23, UNSW]
    contract = schema.get_contract(contract_name)
    cache_root = guard.safe_mkdir(cache_root)
    if Path(cache_root).resolve() == guard.CACHE_ROOT.resolve():
        raise V3CacheError("La caché v4-b no puede escribirse en cache_v4/ (es la de v4-a); use cache_v4/v4b")
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    cache.register_taxonomy(con)
    entries = plan(datasets)
    out = []
    for i, e in enumerate(sorted(entries, key=lambda e: e["size_bytes"])):
        st = build_one(con, e, cache_root, contract, force)
        out.append(st)
        log(f"[cache-v4b {i + 1}/{len(entries)}] {e['dataset']}/{e['stem']}: {st['n_rows']:,} filas "
            f"({st['n_excluded_by_labels']:,} excluidas por etiqueta), {st['n_unique_feat']:,} únicos, "
            f"{st['seconds']} s, RSS {guard.rss_gib():.2f} GiB")
    if UNSW in datasets:
        for st in copy_unsw(con, cache_root, contract, force):
            out.append(st)
            log(f"[cache-v4b] {UNSW}/{st['source_file']}: {st['n_rows']:,} filas (de la caché v4-a)")
    return out

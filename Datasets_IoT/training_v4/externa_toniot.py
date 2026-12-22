"""CIC-ToN-IoT -> filas canónicas (SOLO validación externa; CSV de CICFlowMeter Java).

CIC-ToN-IoT es ToN-IoT (UNSW Canberra, 2019) reextraído con CICFlowMeter Java: el mismo
dialecto que CIC-UNSW-NB15 en el entrenamiento, distinto del extractor v4 (IoT-23,
CICIoT2023, Edge-IIoTset). No hay PCAP: las etiquetas son las publicadas y solo se corrigen
por exclusión. Se reutiliza la conversión de `cache.build_select` (contrato `cicflow_v4b`),
leyendo de una vista que renombra y filtra el CSV.

Atacantes: las Kali 192.168.1.30–192.168.1.39. Los 2,84 M flujos de ataque tienen todos una
Kali como extremo.

Reglas de exclusión (columna `regla` del informe):
  ARP_MAL_LEIDO        Protocol = 0: paquetes ARP que CICFlowMeter lee como IP (IP invertidas
                       como "1.1.192.168", campos ARP como "8.6.0.1", puertos 0). CIC-UNSW-NB15
                       no tiene ninguno y el extractor v4 descarta ARP. Ambas variantes.
  BENIGNO_CON_KALI     etiqueta benigna con una Kali como origen o destino. Casi todos son la
                       respuesta del servidor atacado (puerto 80) que CICFlowMeter separó en
                       otro flujo; el etiquetado publicado solo reconoce al atacante como
                       origen. Misma política que CICIoT2023 y Edge-IIoTset: un flujo con el
                       atacante es ataque o se excluye, nunca benigno. Solo la variante
                       `corregidas`.

Variantes (decisión del autor, 2026-12-01):
  corregidas   principal: sin ARP y sin benignos con Kali.
  publicadas   secundaria: etiquetas publicadas, solo sin ARP. Sirve para mostrar cuánto
               cambia la tasa de falsos positivos por el error de etiquetado.

`Attack` -> etiqueta de la taxonomía v4 en `TON_TO_TAXONOMY` (mapa cerrado: un nombre nuevo
aborta). Ransomware -> Malware_C2 y mitm -> no observable, como en Edge-IIoTset.

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.externa_toniot build [--force]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import pyarrow.parquet as pq

from . import cache, grouping, guard, schema, sources, taxonomy

BASE = Path(__file__).resolve().parents[1]
DATASET = "CIC-ToN-IoT"
STEM = "CIC-ToN-IoT"
#: Disco externo, solo lectura (los datos se movieron allí; `--csv` cambia la ruta).
CSV_PATH = guard.data_root() / "Validacion_externa" / DATASET / f"{STEM}.csv"
OUT_ROOT = BASE / "cache_v4" / "Validacion_externa" / DATASET
REPORT_DIR = BASE / "output_v4" / "Validacion_externa" / DATASET
CONTRACT = "cicflow_v4b"
RULES_VERSION = "cic_toniot_exclusion@1.0.0"
VARIANTS = ("corregidas", "publicadas")

#: Las Kali de ToN-IoT (192.168.1.30-39).
KALI_REGEX = r"^192\.168\.1\.3[0-9]$"
#: Misma agrupación que CIC-UNSW-NB15 (mismo extractor): sesión (pausa > 300 s) + 15 min.
SOURCE = sources.Source(DATASET, "", schema.EXTRACTOR_JAVA, "session_window", 15, 1,
                        notes="Validación externa. CICFlowMeter Java, como CIC-UNSW-NB15.")

TON_TO_TAXONOMY = {
    "Benign": "Benign",
    "xss": "XSS",                          # Exploit_Injection
    "injection": "SqlInjection",           # Exploit_Injection (SQL y código)
    "password": "DictionaryBruteForce",    # BruteForce
    "scanning": "Reconnaissance",          # Reconnaissance
    "backdoor": "Backdoor",                # Malware_C2
    "ransomware": "Backdoor_Malware",      # Malware_C2 (mismo criterio que Edge-IIoTset)
    "ddos": "DDoS",                        # DoS_DDoS
    "dos": "DoS",                          # DoS_DDoS
    "mitm": "MITM-ArpSpoofing",            # __NOT_OBSERVABLE__ (fuera de L1 y L2)
}


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _sq(s: str) -> str:
    return s.replace("'", "''")


def _raw(path: str) -> str:
    return f"read_csv('{_sq(path)}', all_varchar=true, header=true, delim=',', quote='\"')"


def _kali(col: str) -> str:
    return f"regexp_matches(trim(\"{col}\"), '{KALI_REGEX}')"


def rule_sql() -> str:
    """Regla de cada fila del CSV crudo (NULL = se queda en ambas variantes)."""
    return (f"CASE WHEN trim(\"Protocol\") = '0' THEN 'ARP_MAL_LEIDO' "
            f"WHEN trim(\"Label\") = '0' AND ({_kali('Src IP')} OR {_kali('Dst IP')}) THEN 'BENIGNO_CON_KALI' END")


def relation_sql(path: str, variant: str) -> str:
    """Subconsulta que sustituye al CSV en `cache.build_select`: filtra y añade `Detailed_Label`."""
    if variant not in VARIANTS:
        raise ValueError(f"variante desconocida: {variant!r}")
    mapping = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in TON_TO_TAXONOMY.items())
    drop = "('ARP_MAL_LEIDO', 'BENIGNO_CON_KALI')" if variant == "corregidas" else "('ARP_MAL_LEIDO')"
    return f"""(SELECT * EXCLUDE (regla) FROM (
        SELECT *, CASE trim("Attack") {mapping} END AS "Detailed_Label", {rule_sql()} AS regla
        FROM {_raw(path)}) WHERE regla IS NULL OR regla NOT IN {drop})"""


def audit(con, path: str) -> dict:
    """Conteos por regla y por clase publicada; aborta ante un `Attack` sin mapear."""
    unknown = [r[0] for r in con.execute(f'SELECT DISTINCT trim("Attack") FROM {_raw(path)}').fetchall()
               if r[0] not in TON_TO_TAXONOMY]
    if unknown:
        raise taxonomy.TaxonomyError({f"Attack={u}" for u in unknown})
    rows = con.execute(f"""SELECT trim("Label"), trim("Attack"), {rule_sql()} AS regla, count(*)
                           FROM {_raw(path)} GROUP BY ALL""").fetchall()
    out = {"n_csv": sum(r[3] for r in rows), "por_regla": {}, "por_clase": {}}
    for lab, att, regla, n in rows:
        k = regla or "SE_QUEDA"
        out["por_regla"][k] = out["por_regla"].get(k, 0) + n
        c = out["por_clase"].setdefault(att, {"label": lab, "taxonomia": TON_TO_TAXONOMY[att],
                                              "familia": taxonomy.map_detailed_label(TON_TO_TAXONOMY[att])[0]})
        c[k] = c.get(k, 0) + n
    return out


def build_variant(con, path: str, variant: str, boundaries: list[str], contract, force: bool) -> dict:
    out_dir = guard.safe_mkdir(OUT_ROOT / "rows" / variant)
    out = guard.assert_writable(out_dir / f"{STEM}.parquet")
    stats_path = guard.assert_writable(out_dir / f"{STEM}.stats.json")
    if out.exists() and stats_path.exists() and not force:
        old = json.loads(stats_path.read_text())
        if old.get("rules_version") == RULES_VERSION:
            log(f"{variant}: ya hecho")
            return old
    t0 = time.time()
    rel = relation_sql(path, variant)
    header = cache.csv_header(con, path, relation=rel)
    fp = cache.fingerprint(con, path, header, relation=rel)
    if fp["measured_extractor"] in schema.EXTRACTOR_SEMANTICS and fp["measured_extractor"] != SOURCE.extractor:
        raise schema.SchemaError(f"{variant}: la huella mide {fp['measured_extractor']}, no {SOURCE.extractor}", fp)
    sql = cache.build_select(header, SOURCE, STEM, path, contract, boundaries, relation=rel)
    tmp = guard.assert_writable(out_dir / f".{STEM}.tmp.parquet")
    if tmp.exists():
        tmp.unlink()
    con.execute(f"COPY ({sql}) TO '{_sq(str(tmp))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 122880)")
    bad = con.execute(f"""SELECT DISTINCT label_raw || ' / ' || detailed_raw FROM '{_sq(str(tmp))}'
                          WHERE l1 IS NULL OR l2_family IS NULL OR l1 = -1""").fetchall()
    if bad:
        tmp.unlink()
        raise taxonomy.TaxonomyError({b[0] for b in bad})
    got, want = pq.read_schema(tmp), cache.expected_arrow_schema(contract)
    if not got.equals(want, check_metadata=False):
        tmp.unlink()
        raise schema.SchemaError(f"{variant}: el Parquet no cumple el esquema explícito.")
    stats = cache.file_stats(con, str(tmp), contract)
    if stats["n_ts_null"]:
        tmp.unlink()
        raise schema.SchemaError(f"{variant}: {stats['n_ts_null']} marcas de tiempo sin leer")
    stats.update({"dataset": DATASET, "source_file": STEM, "variant": variant, "rules_version": RULES_VERSION,
                  "csv_path": path, "csv_size_bytes": os.path.getsize(path), "contract": contract.name,
                  "extractor_declared": SOURCE.extractor, "grouping": "session_window/15min, pausa 300 s",
                  "fingerprint": fp, "parquet_size_bytes": tmp.stat().st_size,
                  "seconds": round(time.time() - t0, 1)})
    os.replace(tmp, out)
    guard.safe_write_text(stats_path, json.dumps(stats, indent=1, ensure_ascii=False))
    log(f"{variant}: {stats['n_rows']:,} filas, {stats['n_unique_feat']:,} vectores únicos, "
        f"{stats['n_groups']} grupos, {stats['seconds']} s")
    return stats


def report(aud: dict, stats: dict) -> None:
    rep = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "rules_version": RULES_VERSION,
           "kali_regex": KALI_REGEX, "ton_to_taxonomy": TON_TO_TAXONOMY, "auditoria_csv": aud,
           "variantes": {v: {k: s[k] for k in ("n_rows", "n_unique_obs", "n_unique_feat", "n_groups",
                                                "ts_min", "ts_max", "labels", "fingerprint", "parquet_size_bytes")}
                         for v, s in stats.items()}}
    guard.safe_mkdir(REPORT_DIR)
    guard.safe_write_text(REPORT_DIR / "etiquetas.json", json.dumps(rep, indent=1, ensure_ascii=False))
    reglas = ["SE_QUEDA", "BENIGNO_CON_KALI", "ARP_MAL_LEIDO"]
    L = ["# CIC-ToN-IoT: filas para la validación externa", "",
         f"Generado: {rep['generated']}. Reglas `{RULES_VERSION}`. Contrato `{CONTRACT}`, CICFlowMeter Java "
         f"(huella: `{stats['corregidas']['fingerprint']['measured_extractor']}`). Kali: `{KALI_REGEX}`.", "",
         f"CSV: {aud['n_csv']:,} flujos. " + "; ".join(f"`{k}` {aud['por_regla'].get(k, 0):,}" for k in reglas) + ".", "",
         "## Por clase publicada", "",
         "| Attack | Etiqueta v4 | Familia | " + " | ".join(reglas) + " |", "|---|---|---|" + "---:|" * len(reglas)]
    for att, c in sorted(aud["por_clase"].items(), key=lambda x: -sum(v for k, v in x[1].items() if k in reglas)):
        L.append(f"| {att} | {c['taxonomia']} | `{c['familia']}` | " + " | ".join(f"{c.get(k, 0):,}" for k in reglas) + " |")
    L += ["", "## Variantes", "", "| Variante | Filas | Vectores únicos | Grupos | Benigno | Malicioso L1 | No observable |",
          "|---|---:|---:|---:|---:|---:|---:|"]
    for v, s in stats.items():
        ben = sum(x["n"] for x in s["labels"] if x["l1"] == 0)
        mal = sum(x["n"] for x in s["labels"] if x["l1"] == 1 and x["l2_family"] != taxonomy.NOT_OBSERVABLE)
        no = sum(x["n"] for x in s["labels"] if x["l2_family"] == taxonomy.NOT_OBSERVABLE)
        L.append(f"| {v} | {s['n_rows']:,} | {s['n_unique_feat']:,} | {s['n_groups']} | {ben:,} | {mal:,} | {no:,} |")
    L += ["", "- `ARP_MAL_LEIDO` (ambas variantes): Protocol = 0, ARP leído como IP por CICFlowMeter.",
          "- `BENIGNO_CON_KALI` (solo `corregidas`): etiqueta benigna con una Kali como extremo; casi todo "
          "son respuestas del servidor atacado separadas en otro flujo.",
          "- Ransomware -> Malware_C2 y mitm -> no observable, como en Edge-IIoTset."]
    guard.safe_write_text(REPORT_DIR / "etiquetas.md", "\n".join(L) + "\n")
    log(f"informe en {REPORT_DIR}/etiquetas.md")


def cmd_build(args) -> None:
    path = str(args.csv)
    if not any(part in guard.EXTERNAL_ONLY_DIR_NAMES for part in Path(path).parts):
        raise SystemExit(f"{path} no está bajo una carpeta de validación externa")
    contract = schema.get_contract(CONTRACT)
    con = cache.connect(BASE / "cache_v4" / "tmp", args.threads, args.memory_limit)
    cache.register_taxonomy(con)
    log("auditoría del CSV")
    aud = audit(con, path)
    bpath = guard.assert_writable(guard.safe_mkdir(OUT_ROOT / "rows") / f"{STEM}.sessions.json")
    if bpath.exists() and not args.force:
        bounds = json.loads(bpath.read_text())
    else:
        # límites de sesión sobre las filas sin ARP: iguales para las dos variantes
        rel = f"(SELECT * FROM {_raw(path)} WHERE trim(\"Protocol\") <> '0')"
        bounds = [r[0] for r in con.execute(grouping.sql_session_boundaries(path, SOURCE.session_gap_seconds,
                                                                             relation=rel)).fetchall()]
        guard.safe_write_text(bpath, json.dumps(bounds))
    log(f"{len(bounds)} sesiones")
    stats = {v: build_variant(con, path, v, bounds, contract, args.force) for v in VARIANTS}
    report(aud, stats)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="externa_toniot", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="convertir el CSV a filas canónicas (dos variantes)")
    b.add_argument("--csv", type=Path, default=CSV_PATH)
    b.add_argument("--force", action="store_true")
    b.add_argument("--memory-limit", default="6GB")
    b.add_argument("--threads", type=int, default=6)
    b.set_defaults(fn=cmd_build)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

"""Etiquetado de CICIoT2023 por atacante (salida del extractor v4, contrato cicflow_base_v3).

CICIoT2023 etiqueta cada PCAP entero con el nombre del ataque, pero cada PCAP graba toda la
red del laboratorio (105 equipos) mientras dura el ataque. Aquí solo es ataque lo que hacen
los 7 atacantes (Raspberry Pi, identificados por MAC en el inventario del 2026-11-29 y
confirmados por el autor). El tráfico de fondo de los demás dispositivos se excluye.

Reglas, en orden (columna `correction_rule`):

  Benign_Final (captura sin ataques):
    BENIGNO          todo el archivo -> Benign / Benign
  DNS_Spoofing (el atacante envenena ARP; el ataque son las respuestas DNS falsas):
    DNS_SPOOF        DNS (UDP 53) de una víctima desviado a la MAC del atacante, o DNS que el
                     atacante envía con una IP que no es la suya -> Malicious / DNS_Spoofing
    PROPIO_ATACANTE  DNS del atacante con su propia IP -> excluido
    DESVIADO_ARP     tráfico no DNS de una víctima desviado al atacante (tráfico normal) -> excluido
    ATACANTE_NO_DNS  otro tráfico del atacante en esta captura -> excluido
  Resto de clases de ataque:
    ATACANTE         un atacante es origen o destino -> Malicious / <clase>
    PROPIO_ATACANTE  tráfico propio del atacante: multicast o broadcast, DNS/NTP/mDNS/SSDP/DHCP
                     por UDP, o salida a Internet con su IP interna -> excluido
  Todas:
    FONDO            ningún atacante participa -> excluido

Excluido = `label_corrected` y `detailed_corrected` nulos. MITM-ArpSpoofing conserva su
etiqueta y la taxonomía la deja fuera de L1 y L2 (no observable).

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.label_ciciot2023 label [--only STEM ...] [--force]
    ../.venv/bin/python -m training_v4.label_ciciot2023 report
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import duckdb

from . import guard, taxonomy
from .iot23_v3 import obs_hash_sql

BASE = Path(__file__).resolve().parents[1]
EXTRACT_DIR = BASE / "cache_v4" / "extract_v3" / "CICIoT2023"
OUT_DIR = BASE / "cache_v4" / "labels_ciciot2023"
REPORT_DIR = BASE / "output_v4" / "labels_ciciot2023"
TMP_DIR = BASE / "cache_v4" / "tmp"

DATASET = "CICIoT2023"
RULES_VERSION = "ciciot2023_atacantes@1.0.0"
BENIGN_DIR = "Benign_Final"
DNS_SPOOF_DIR = "DNS_Spoofing"

#: Los 7 atacantes (Raspberry Pi). Inventario: output_v4/ciciot2023_inventario/inventario.md.
#: Confirmados por el autor el 2026-11-29.
ATTACKERS = (
    "dc:a6:32:dc:27:d5", "dc:a6:32:c9:e4:90", "dc:a6:32:c9:e5:a4", "dc:a6:32:c9:e4:d5",
    "e4:5f:01:55:90:c4", "dc:a6:32:c9:e5:ef", "dc:a6:32:c9:e4:ab",
)
LAB_NET = "192.168.137.%"
#: Servicios UDP de mantenimiento: DNS, NTP, mDNS, SSDP, DHCP. Solo UDP: en PSHACK 1-2 y
#: RSTFIN 2 el flood apunta por TCP a puertos como el 53 y eso sí es ataque.
SERVICE_UDP_PORTS = (53, 123, 5353, 1900, 67, 68)

REASONS = {
    "BENIGNO": "captura benigna (Benign_Final): sin ataques",
    "ATACANTE": "participa un atacante (MAC origen o destino)",
    "DNS_SPOOF": "DNS desviado al atacante o enviado por él con IP ajena",
    "PROPIO_ATACANTE": "tráfico propio del atacante (mantenimiento, multicast o salida a Internet)",
    "DESVIADO_ARP": "tráfico normal de una víctima desviado al atacante por envenenamiento ARP",
    "ATACANTE_NO_DNS": "tráfico del atacante que no es DNS en la captura de DNS_Spoofing",
    "FONDO": "tráfico de fondo: no participa ningún atacante",
}
EXCLUDED = ("PROPIO_ATACANTE", "DESVIADO_ARP", "ATACANTE_NO_DNS", "FONDO")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _lit(values) -> str:
    return "(" + ", ".join(f"'{v}'" if isinstance(v, str) else str(v) for v in values) + ")"


def params() -> dict:
    p = {"rules_version": RULES_VERSION, "attackers": list(ATTACKERS), "lab_net": LAB_NET,
         "service_udp_ports": list(SERVICE_UDP_PORTS), "benign_dir": BENIGN_DIR,
         "dns_spoof_dir": DNS_SPOOF_DIR}
    p["params_hash"] = hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16]
    return p


def label_sql(pq: str, clase: str, stem: str) -> str:
    """SELECT con una fila por flujo del Parquet del extractor, en el mismo orden (`fila`)."""
    A = _lit(ATTACKERS)
    if clase == BENIGN_DIR:
        rule = "'BENIGNO'"
    elif clase == DNS_SPOOF_DIR:
        rule = """CASE
            WHEN dns AND d_att AND NOT s_att THEN 'DNS_SPOOF'
            WHEN dns AND s_att AND (own_ip IS NULL OR sip <> own_ip) THEN 'DNS_SPOOF'
            WHEN dns AND (s_att OR d_att) THEN 'PROPIO_ATACANTE'
            WHEN d_att AND NOT s_att THEN 'DESVIADO_ARP'
            WHEN s_att THEN 'ATACANTE_NO_DNS'
            ELSE 'FONDO' END"""
    else:
        rule = """CASE
            WHEN NOT (s_att OR d_att) THEN 'FONDO'
            WHEN multi OR svc_udp OR salida THEN 'PROPIO_ATACANTE'
            ELSE 'ATACANTE' END"""
    detailed_attack = "'DNS_Spoofing'" if clase == DNS_SPOOF_DIR else f"'{clase}'"
    reasons = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in REASONS.items())
    excl = _lit(EXCLUDED)
    label_orig = "'Benign'" if clase == BENIGN_DIR else "'Malicious'"
    detailed_orig = "'Benign'" if clase == BENIGN_DIR else f"'{clase}'"
    return f"""
    WITH f AS (
      SELECT file_row_number AS fila, {obs_hash_sql(DATASET)} AS obs_hash,
             "Src MAC" AS smac, "Dst MAC" AS dmac, "Src IP" AS sip, "Dst IP" AS dip,
             "Src Port" AS sport, "Dst Port" AS dport, "Protocol" AS proto
      FROM read_parquet('{pq}', file_row_number=true)),
    own AS (  -- IP propia de cada atacante en este PCAP: la que más usa como origen dentro del laboratorio
      SELECT smac AS mac, mode(sip) AS own_ip FROM f
      WHERE smac IN {A} AND sip LIKE '{LAB_NET}' GROUP BY 1),
    g AS (
      SELECT f.*, own.own_ip,
             smac IN {A} AS s_att, dmac IN {A} AS d_att,
             (dip LIKE '224.%' OR dip LIKE '239.%' OR dip LIKE 'ff0%' OR dip LIKE '%.255'
              OR dmac = 'ff:ff:ff:ff:ff:ff' OR dmac LIKE '01:00:5e%' OR dmac LIKE '33:33%') AS multi,
             (proto = 17 AND (dport IN {_lit(SERVICE_UDP_PORTS)} OR sport IN {_lit(SERVICE_UDP_PORTS)})) AS svc_udp,
             (proto = 17 AND (dport = 53 OR sport = 53)) AS dns,
             (smac IN {A} AND sip LIKE '{LAB_NET}' AND NOT dip LIKE '{LAB_NET}') AS salida
      FROM f LEFT JOIN own ON f.smac = own.mac),
    r AS (SELECT g.*, {rule} AS correction_rule FROM g)
    SELECT obs_hash, fila, '{DATASET}' AS dataset, '{stem}' AS source_file, '{clase}' AS clase,
           {label_orig} AS label_orig, {detailed_orig} AS detailed_orig,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE 'Malicious' END AS label_corrected,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE {detailed_attack} END AS detailed_corrected,
           correction_rule,
           CASE correction_rule {reasons} END AS correction_reason,
           CASE WHEN s_att THEN smac WHEN d_att THEN dmac END AS attacker_mac
    FROM r ORDER BY fila"""


def label_file(con, pq: Path, force: bool) -> dict:
    clase, stem = pq.parent.name, pq.stem
    out = OUT_DIR / f"{stem}.parquet"
    meta_path = OUT_DIR / f"{stem}.meta.json"
    guard.assert_writable(str(out))
    ext_meta = json.loads(pq.with_suffix(".meta.json").read_text())
    prm = params()
    if not force and out.exists() and meta_path.exists():
        old = json.loads(meta_path.read_text())
        if old.get("params", {}).get("params_hash") == prm["params_hash"]:
            log(f"{clase}/{stem}: ya hecho con los mismos parametros")
            return old
    t0 = time.time()
    tmp = Path(f"{out}.tmp")
    con.execute(f"COPY ({label_sql(str(pq), clase, stem)}) TO '{tmp}' (FORMAT parquet, COMPRESSION zstd)")
    n, n_hash = con.execute(f"SELECT count(*), count(DISTINCT obs_hash) FROM read_parquet('{tmp}')").fetchone()
    if n != ext_meta["flows"]["emitted"]:
        tmp.unlink()
        raise SystemExit(f"{stem}: {n} filas etiquetadas frente a {ext_meta['flows']['emitted']} flujos del extractor")
    rules = dict(con.execute(f"SELECT correction_rule, count(*) FROM read_parquet('{tmp}') GROUP BY 1").fetchall())
    tmp.replace(out)
    meta = {
        "dataset": DATASET, "source_file": stem, "clase": clase, "params": prm,
        "input": {"parquet": str(pq), "pcap_sha256": ext_meta["input"]["sha256"],
                  "contract": ext_meta["contract"], "contract_version": ext_meta["contract_version"],
                  "extractor_version": ext_meta["extractor_version"],
                  "split_on_new_syn": ext_meta["params"]["split_on_new_syn"]},
        "n_flows": n, "obs_hash_unique": n == n_hash, "obs_hash_duplicates": n - n_hash,
        "rules": rules,
        "kept": sum(v for k, v in rules.items() if k not in EXCLUDED),
        "excluded": sum(v for k, v in rules.items() if k in EXCLUDED),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "seconds": round(time.time() - t0, 1),
    }
    guard.safe_write_text(str(meta_path), json.dumps(meta, indent=2, ensure_ascii=False))
    aviso = "" if n == n_hash else f"; AVISO obs_hash repetido {n - n_hash:,}"
    log(f"{clase}/{stem}: {n:,} flujos, se quedan {meta['kept']:,}, excluidos {meta['excluded']:,} "
        f"({meta['seconds']} s){aviso}")
    return meta


def cmd_label(args) -> None:
    guard.safe_mkdir(OUT_DIR)
    con = duckdb.connect(":memory:")
    con.execute(f"SET memory_limit='{args.memory_limit}'")
    con.execute(f"SET temp_directory='{guard.safe_mkdir(TMP_DIR)}'")
    con.execute(f"SET threads={int(args.threads)}")
    files = sorted(EXTRACT_DIR.glob("*/*.parquet"))
    if args.only:
        files = [f for f in files if f.stem in set(args.only)]
        missing = set(args.only) - {f.stem for f in files}
        if missing:
            raise SystemExit(f"no existen: {sorted(missing)}")
    for pq in files:
        label_file(con, pq, args.force)
    cmd_report(args)


def cmd_report(args) -> None:
    metas = [json.loads(p.read_text()) for p in sorted(OUT_DIR.glob("*.meta.json"))]
    if not metas:
        raise SystemExit("no hay etiquetas todavía")
    per = {}
    for m in metas:
        c = per.setdefault(m["clase"], {"pcap": 0, "flujos": 0, "kept": 0, "rules": {}})
        c["pcap"] += 1
        c["flujos"] += m["n_flows"]
        c["kept"] += m["kept"]
        for k, v in m["rules"].items():
            c["rules"][k] = c["rules"].get(k, 0) + v
    fam = {}
    for clase, c in per.items():
        f = taxonomy.map_detailed_label("Benign" if clase == BENIGN_DIR else clase)[0]
        d = fam.setdefault(f, {"flujos": 0, "kept": 0})
        d["flujos"] += c["flujos"]
        d["kept"] += c["kept"]
    tot = {"pcap": len(metas), "flujos": sum(c["flujos"] for c in per.values()),
           "kept": sum(c["kept"] for c in per.values())}
    tot["excluded"] = tot["flujos"] - tot["kept"]
    dup = sum(m["obs_hash_duplicates"] for m in metas)
    rules_seen = sorted({k for c in per.values() for k in c["rules"]})
    rep = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "params": params(), "totals": tot,
           "obs_hash_duplicates": dup, "por_clase": per, "por_familia": fam}
    guard.safe_mkdir(REPORT_DIR)
    guard.safe_write_text(str(REPORT_DIR / "report.json"), json.dumps(rep, indent=2, ensure_ascii=False))

    def pct(a, b):
        return f"{100 * a / b:.1f}" if b else "-"
    L = ["# CICIoT2023: etiquetado por atacante", "",
         f"Generado: {rep['generated']}. Reglas `{RULES_VERSION}` (hash `{rep['params']['params_hash']}`). "
         f"Atacantes: {', '.join(f'`{a}`' for a in ATTACKERS)}.", "",
         f"- PCAP: {tot['pcap']}; flujos: {tot['flujos']:,}; se quedan {tot['kept']:,} ({pct(tot['kept'], tot['flujos'])} %); "
         f"excluidos {tot['excluded']:,}.",
         f"- `obs_hash` repetidos dentro de un archivo: {dup:,}.", "",
         "## Por familia", "", "| Familia | Flujos | Se quedan | % |", "|---|---:|---:|---:|"]
    for f, d in sorted(fam.items(), key=lambda x: -x[1]["flujos"]):
        L.append(f"| `{f}` | {d['flujos']:,} | {d['kept']:,} | {pct(d['kept'], d['flujos'])} |")
    L += ["", "## Por clase", "",
          "| Clase | PCAP | Flujos | Se quedan | % | " + " | ".join(rules_seen) + " |",
          "|---|---:|---:|---:|---:|" + "---:|" * len(rules_seen)]
    for clase, c in sorted(per.items(), key=lambda x: -x[1]["flujos"]):
        L.append(f"| {clase} | {c['pcap']} | {c['flujos']:,} | {c['kept']:,} | {pct(c['kept'], c['flujos'])} | "
                 + " | ".join(f"{c['rules'].get(k, 0):,}" for k in rules_seen) + " |")
    L += ["", "## Reglas", ""] + [f"- `{k}`: {v}{' (excluido)' if k in EXCLUDED else ''}." for k, v in REASONS.items()]
    guard.safe_write_text(str(REPORT_DIR / "report.md"), "\n".join(L) + "\n")
    log(f"informe en {REPORT_DIR}/report.md")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="label_ciciot2023", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("label", help="etiquetar los PCAP extraídos de CICIoT2023")
    a.add_argument("--only", action="append", metavar="STEM", help="solo este PCAP (repetible)")
    a.add_argument("--force", action="store_true")
    a.add_argument("--memory-limit", default="8GB")
    a.add_argument("--threads", type=int, default=6)
    a.set_defaults(fn=cmd_label)
    r = sub.add_parser("report", help="rehacer el informe desde los JSON laterales")
    r.set_defaults(fn=cmd_report)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

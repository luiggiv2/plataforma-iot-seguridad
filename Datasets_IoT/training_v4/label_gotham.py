"""Etiquetado por atacante de las capturas del laboratorio simulado GothAM (SOLO validación externa).

Las capturas se hicieron con GothAM (github.com/xsaga/gotham-iot-testbed), en
una VM Ubuntu sobre un host Windows, con montajes Docker propios (sus IP no son las del
repositorio original). El autor confirmó el 2026-12-01 el atacante de cada captura y que en las
capturas benignas solo se generó tráfico benigno. Las reglas de exclusión de abajo siguen
igualmente: en `benigno_nuevo` se hallaron 8.975 flujos de .3.10 con la firma exacta de la fuerza
bruta MQTT de `Metasploit prueba` y 64.404 flujos SYN desde una IP falsificada (7.176.188.181)
con la MAC de .3.10. No se etiquetan como ataque (nadie lo confirmó): se excluyen (decisión del
autor, 2026-12-01).

Reglas (columna `correction_rule`):
  Capturas benignas:
    BENIGNO               -> Benign / Benign
    ATACANTE_EN_BENIGNO   participa una IP atacante conocida de cualquier montaje -> excluido
    ORIGEN_PUBLICO        IP de origen fuera de las redes privadas hacia la LAN (falsificada en un
                          laboratorio Docker sin Internet de entrada) -> excluido
  Capturas de ataque:
    ATACANTE              participa la IP del atacante de esa captura -> Malicious / <clase>
    PROPIO_ATACANTE       tráfico propio del atacante: multicast o broadcast, DNS/NTP/mDNS/SSDP/DHCP
                          por UDP, o salida a Internet -> excluido
    FONDO                 no participa el atacante -> excluido
  MITM por ARP (mitm1h):
    NO_OBSERVABLE         toda la captura -> excluido (el extractor descarta ARP)

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.label_gotham label [--force]
    ../.venv/bin/python -m training_v4.label_gotham report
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
ROOT = BASE / "cache_v4" / "Validacion_externa" / "GothAM"
EXTRACT_DIR = ROOT / "extract_v3"
OUT_DIR = ROOT / "labels"
REPORT_DIR = BASE / "output_v4" / "Validacion_externa" / "GothAM"

DATASET = "GothAM"
RULES_VERSION = "gotham_atacante@1.1.0"
SERVICE_UDP_PORTS = (53, 123, 5353, 1900, 67, 68)

#: captura -> (tipo, IP atacantes, etiqueta de la taxonomía v4). Confirmado por el autor el 2026-12-01.
CAPTURAS = {
    "Benigno_prueba1": ("benigno", (), "Benign"),
    "benigno1h": ("benigno", (), "Benign"),
    "benigno3h": ("benigno", (), "Benign"),
    "benigno_nuevo": ("benigno", (), "Benign"),
    "benigno_camara": ("benigno", (), "Benign"),
    "ncamara1": ("benigno", (), "Benign"),
    "DOS_Prueba": ("ataque", ("192.168.3.10",), "DoS"),                        # DoS lento contra MQTT
    "Metasploit prueba": ("ataque", ("192.168.3.10",), "DictionaryBruteForce"),  # fuerza bruta MQTT
    "slowloris": ("ataque", ("192.168.20.50",), "DDoS-SlowLoris"),            # conexiones lentas a MQTT
    "mirai prueba": ("ataque", ("192.168.2.30",), "PartOfAHorizontalPortScan"),  # escaneo telnet (dudoso)
    "mirai_nueva_prueba": ("ataque", ("192.168.10.50",), "Mirai-udpplain"),   # inundación UDP
    "merlin_prueba": ("ataque", ("192.168.1.10",), "C&C"),                    # Merlin: CNC .1.10, agente .1.20
    "comand_injection": ("ataque", ("192.168.10.50",), "CommandInjection"),
    "script_injection": ("ataque", ("192.168.10.50",), "XSS"),
    "script_injection2": ("ataque", ("192.168.10.50",), "XSS"),
    "mitm1h": ("no_observable", ("192.168.3.10",), "MITM-ArpSpoofing"),
}
ATACANTES_CONOCIDOS = tuple(sorted({ip for _, ips, _ in CAPTURAS.values() for ip in ips}))
DOUBTFUL = {
    "mirai prueba": "Conexiones repetidas a telnet (23) con ~12 bytes por intento: escaneo de Mirai. Se etiqueta "
                    "como IoT-23 (PartOfAHorizontalPortScan, Reconnaissance); podría leerse como fuerza bruta.",
    "DOS_Prueba": "8 conexiones lentas a MQTT: DoS genérico (DoS_DDoS). Muy pocos flujos para medir.",
    "slowloris": "SlowTT/slowloris contra MQTT (no HTTP): familia DoS_DDoS; la clase fina Flood_HTTP es aproximada.",
    "script_injection": "Inyección de scripts en mensajes MQTT: Exploit_Injection. 1 flujo de ataque.",
    "benigno_nuevo": "Contiene una fuerza bruta MQTT (.3.10) y una inundación SYN con IP falsificada: excluidas.",
}

REASONS = {
    "BENIGNO": "captura benigna: no participa ningún atacante",
    "ATACANTE_EN_BENIGNO": "participa una IP atacante conocida en una captura benigna",
    "ORIGEN_PUBLICO": "IP de origen pública hacia la LAN en un laboratorio sin Internet de entrada (falsificada)",
    "ATACANTE": "participa el atacante confirmado de la captura",
    "PROPIO_ATACANTE": "tráfico propio del atacante (multicast, DNS/NTP/DHCP al router o a Internet, o salida a Internet)",
    "FONDO": "tráfico de fondo: no participa el atacante",
    "NO_OBSERVABLE": "MITM por ARP: no observable como flujo IP",
}
EXCLUDED = ("ATACANTE_EN_BENIGNO", "ORIGEN_PUBLICO", "PROPIO_ATACANTE", "FONDO", "NO_OBSERVABLE")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _lit(values) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def private_sql(col: str) -> str:
    """IP privada, de enlace local o sin asignar (no puede venir de Internet)."""
    return (f"({col} LIKE '192.168.%' OR {col} LIKE '10.%' OR regexp_matches({col}, '^172\\.(1[6-9]|2[0-9]|3[01])\\.') "
            f"OR {col} LIKE 'fe80:%' OR {col} = '0.0.0.0' OR {col} LIKE '169.254.%')")


def params() -> dict:
    p = {"rules_version": RULES_VERSION, "capturas": {k: list(v[:1]) + [list(v[1]), v[2]] for k, v in CAPTURAS.items()},
         "service_udp_ports": list(SERVICE_UDP_PORTS)}
    p["params_hash"] = hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16]
    return p


def label_sql(pq: str, stem: str) -> str:
    if stem not in CAPTURAS:
        raise SystemExit(f"captura sin entrada en CAPTURAS: {stem!r}")
    tipo, atacantes, clase = CAPTURAS[stem]
    taxonomy.map_detailed_label(clase)
    if tipo == "benigno":
        A = _lit(ATACANTES_CONOCIDOS)
        rule = f"""CASE WHEN sip IN {A} OR dip IN {A} THEN 'ATACANTE_EN_BENIGNO'
                        WHEN NOT {private_sql('sip')} AND {private_sql('dip')} THEN 'ORIGEN_PUBLICO'
                        ELSE 'BENIGNO' END"""
    elif tipo == "ataque":
        A = _lit(atacantes)
        # 1.1.0: el mantenimiento UDP (DNS, NTP...) solo es propio si el otro extremo es el router (.1) o
        # Internet; una inundación UDP que cae en el puerto 53 o 123 de la víctima es ataque
        otro = f"(CASE WHEN sip IN {A} THEN dip ELSE sip END)"
        rule = f"""CASE WHEN NOT (sip IN {A} OR dip IN {A}) THEN 'FONDO'
                        WHEN multi OR (svc_udp AND ({otro} LIKE '%.1' OR NOT {private_sql(otro)}))
                             OR NOT ({private_sql('sip')} AND {private_sql('dip')}) THEN 'PROPIO_ATACANTE'
                        ELSE 'ATACANTE' END"""
    else:
        rule = "'NO_OBSERVABLE'"
    reasons = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in REASONS.items())
    excl = _lit(EXCLUDED)
    lab = "'Benign'" if tipo == "benigno" else "'Malicious'"
    return f"""
    WITH f AS (
      SELECT file_row_number AS fila, {obs_hash_sql(DATASET)} AS obs_hash,
             "Src MAC" AS smac, "Dst MAC" AS dmac, "Src IP" AS sip, "Dst IP" AS dip,
             "Src Port" AS sport, "Dst Port" AS dport, "Protocol" AS proto
      FROM read_parquet('{pq}', file_row_number=true)),
    g AS (
      SELECT f.*,
             (dip LIKE '224.%' OR dip LIKE '239.%' OR dip LIKE 'ff0%' OR dip LIKE '%.255'
              OR dmac = 'ff:ff:ff:ff:ff:ff' OR dmac LIKE '01:00:5e%' OR dmac LIKE '33:33%') AS multi,
             (proto = 17 AND (dport IN {tuple(SERVICE_UDP_PORTS)} OR sport IN {tuple(SERVICE_UDP_PORTS)})) AS svc_udp
      FROM f),
    r AS (SELECT g.*, {rule} AS correction_rule FROM g)
    SELECT obs_hash, fila, '{DATASET}' AS dataset, '{stem}' AS source_file, '{tipo}' AS tipo,
           {lab} AS label_orig, '{clase}' AS detailed_orig,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE 'Malicious' END AS label_corrected,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE '{clase}' END AS detailed_corrected,
           correction_rule, CASE correction_rule {reasons} END AS correction_reason
    FROM r ORDER BY fila"""


def label_file(con, pq: Path, force: bool) -> dict:
    stem = pq.stem
    out = guard.assert_writable(OUT_DIR / f"{stem}.parquet")
    meta_path = guard.assert_writable(OUT_DIR / f"{stem}.meta.json")
    ext_meta = json.loads(pq.with_suffix(".meta.json").read_text())
    prm = params()
    if not force and out.exists() and meta_path.exists():
        old = json.loads(meta_path.read_text())
        if old.get("params", {}).get("params_hash") == prm["params_hash"]:
            log(f"{stem}: ya hecho con los mismos parámetros")
            return old
    t0 = time.time()
    tmp = Path(f"{out}.tmp")
    q = str(pq).replace("'", "''")
    con.execute(f"COPY ({label_sql(q, stem)}) TO '{str(tmp).replace(chr(39), chr(39) * 2)}' (FORMAT parquet, COMPRESSION zstd)")
    t = str(tmp).replace("'", "''")
    n, n_hash = con.execute(f"SELECT count(*), count(DISTINCT obs_hash) FROM read_parquet('{t}')").fetchone()
    if n != ext_meta["flows"]["emitted"]:
        tmp.unlink()
        raise SystemExit(f"{stem}: {n} filas etiquetadas frente a {ext_meta['flows']['emitted']} flujos del extractor")
    rules = dict(con.execute(f"SELECT correction_rule, count(*) FROM read_parquet('{t}') GROUP BY 1").fetchall())
    tmp.replace(out)
    tipo, atacantes, clase = CAPTURAS[stem]
    meta = {"dataset": DATASET, "source_file": stem, "tipo": tipo, "atacantes": list(atacantes),
            "detailed_corrected": clase, "familia": taxonomy.map_detailed_label(clase)[0], "dudoso": DOUBTFUL.get(stem),
            "params": prm,
            "input": {"parquet": str(pq), "pcap": ext_meta["input"]["path"], "pcap_sha256": ext_meta["input"]["sha256"],
                      "contract": ext_meta["contract"], "contract_version": ext_meta["contract_version"],
                      "extractor_version": ext_meta["extractor_version"]},
            "n_flows": n, "obs_hash_duplicates": n - n_hash, "rules": rules,
            "kept": sum(v for k, v in rules.items() if k not in EXCLUDED),
            "excluded": sum(v for k, v in rules.items() if k in EXCLUDED),
            "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "seconds": round(time.time() - t0, 1)}
    guard.safe_write_text(str(meta_path), json.dumps(meta, indent=2, ensure_ascii=False))
    log(f"{stem}: {n:,} flujos, se quedan {meta['kept']:,}, excluidos {meta['excluded']:,}")
    return meta


def cmd_label(args) -> None:
    guard.safe_mkdir(OUT_DIR)
    con = duckdb.connect(":memory:")
    files = sorted(EXTRACT_DIR.glob("[!.]*.parquet"))
    missing = set(CAPTURAS) - {f.stem for f in files}
    if missing or len(files) != len(CAPTURAS):
        raise SystemExit(f"capturas esperadas y extraídas no coinciden: faltan {sorted(missing)}")
    for pq in files:
        label_file(con, pq, args.force)
    cmd_report(args)


def cmd_report(args) -> None:
    metas = [json.loads(p.read_text()) for p in sorted(OUT_DIR.glob("*.meta.json"))]
    rules_seen = sorted({k for m in metas for k in m["rules"]})
    fam = {}
    for m in metas:
        d = fam.setdefault(m["familia"], {"capturas": 0, "flujos": 0, "kept": 0})
        d["capturas"] += 1
        d["flujos"] += m["n_flows"]
        d["kept"] += m["kept"]
    rep = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "params": params(), "por_familia": fam,
           "por_captura": {m["source_file"]: {k: m[k] for k in ("tipo", "atacantes", "detailed_corrected", "familia",
                                                               "n_flows", "kept", "excluded", "rules", "dudoso")} for m in metas}}
    guard.safe_mkdir(REPORT_DIR)
    guard.safe_write_text(REPORT_DIR / "etiquetas.json", json.dumps(rep, indent=2, ensure_ascii=False))
    tot_f, tot_k = sum(m["n_flows"] for m in metas), sum(m["kept"] for m in metas)
    L = ["# GothAM: etiquetado por atacante (validación externa)", "",
         f"Generado: {rep['generated']}. Reglas `{RULES_VERSION}` (hash `{rep['params']['params_hash']}`). "
         f"Atacantes confirmados por el autor el 2026-12-01.", "",
         f"- Capturas: {len(metas)}; flujos: {tot_f:,}; se quedan {tot_k:,}; excluidos {tot_f - tot_k:,}.", "",
         "## Por familia", "", "| Familia | Capturas | Flujos | Se quedan |", "|---|---:|---:|---:|"]
    for f, d in sorted(fam.items(), key=lambda x: -x[1]["kept"]):
        L.append(f"| `{f}` | {d['capturas']} | {d['flujos']:,} | {d['kept']:,} |")
    L += ["", "## Por captura", "", "| Captura | Tipo | Atacante | Etiqueta v4 | Flujos | Se quedan | " + " | ".join(rules_seen) + " |",
          "|---|---|---|---|---:|---:|" + "---:|" * len(rules_seen)]
    for m in sorted(metas, key=lambda m: (m["tipo"], m["source_file"])):
        L.append(f"| {m['source_file']} | {m['tipo']} | {', '.join(m['atacantes']) or '—'} | {m['detailed_corrected']} | "
                 f"{m['n_flows']:,} | {m['kept']:,} | " + " | ".join(f"{m['rules'].get(k, 0):,}" for k in rules_seen) + " |")
    L += ["", "## Reglas", ""] + [f"- `{k}`: {v}{' (excluido)' if k in EXCLUDED else ''}." for k, v in REASONS.items()]
    L += ["", "## Decisiones dudosas", ""] + [f"- {k}: {v}" for k, v in DOUBTFUL.items()]
    guard.safe_write_text(REPORT_DIR / "etiquetas.md", "\n".join(L) + "\n")
    log(f"informe en {REPORT_DIR}/etiquetas.md")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="label_gotham", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("label", help="etiquetar las capturas GothAM extraídas")
    a.add_argument("--force", action="store_true")
    a.set_defaults(fn=cmd_label)
    sub.add_parser("report", help="rehacer el informe").set_defaults(fn=cmd_report)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

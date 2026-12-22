"""Etiquetado de Edge-IIoTset por atacante (SOLO validación externa; salida del extractor v4).

Edge-IIoTset (Ferrag et al., 2022) entrega un PCAP por ataque y uno por sensor normal. Los
CSV oficiales (Zeek/TShark) marcan todo el PCAP de ataque como ataque, pero cada PCAP graba
también el tráfico de fondo de la red (multicast, NTP, DNS, HTTPS de la víctima). Aquí solo
es ataque lo que hace el atacante.

Atacante: la Kali (192.168.0.170, tabla V del artículo). La MAC NO sirve para separarla: la
Kali y el cliente legítimo de los sensores (192.168.0.101, 192.168.1.101, 192.168.4.73, ...)
salen por el mismo equipo físico, con la misma MAC (`HOST_MAC`; máquina virtual en puente
sobre Wi-Fi). Por eso el atacante es:
  * la IP 192.168.0.170 como origen o destino, o
  * un paquete de `HOST_MAC` con IP de origen fuera de la LAN (falsificada). Las inundaciones
    TCP SYN, UDP e ICMP usan hping3 con origen aleatorio: millones de IP distintas, no solo
    las de la tabla V. El cliente legítimo siempre usa su IP de la LAN.
Las IP públicas que la tabla V lista como atacantes (Google, Cloudflare) son tráfico de la
víctima hacia Internet (HTTPS, NTP) y quedan como fondo.

Reglas, en orden (columna `correction_rule`):

  Normal traffic (capturas sin ataques):
    BENIGNO                  no participa la Kali -> Benign / Benign
    KALI_EN_NORMAL           participa la Kali -> excluido (se espera 0)
  MITM (ARP spoofing + DNS):
    NO_OBSERVABLE            toda la captura -> excluido. No hay ningún flujo DNS (puerto 53);
                             el envenenamiento ARP lo descarta el extractor y lo demás es
                             tráfico normal (LLMNR, mDNS, NetBIOS, DHCP, NTP, VNC).
  Resto de ataques:
    ATACANTE                 participa la Kali (IP real o falsificada) -> Malicious / <clase>
    PROPIO_ATACANTE          tráfico propio de la Kali con su IP real: multicast o broadcast,
                             DNS/NTP/mDNS/SSDP/DHCP por UDP, o salida a Internet -> excluido
    RESPUESTA_A_FALSIFICADA  la víctima responde a una IP falsificada en un flujo aparte (ICMP
                             "puerto inalcanzable" de la inundación UDP) -> excluido, como en
                             CICIoT2023, donde esas respuestas quedaron como fondo
  Todas:
    FONDO                    no participa la Kali -> excluido

`detailed_orig` guarda el nombre del ataque en Edge-IIoTset; `detailed_corrected` la etiqueta
equivalente de la taxonomía v4 (`EDGE_TO_TAXONOMY`), para medir L2 por familia. Excluido =
`label_corrected` y `detailed_corrected` nulos.

Uso (desde Datasets_IoT/):
    ../.venv/bin/python -m training_v4.label_edge_iiotset label [--only STEM ...] [--force]
    ../.venv/bin/python -m training_v4.label_edge_iiotset report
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
EDGE_DIR = BASE / "cache_v4" / "Validacion_externa" / "Edge-IIoTset"
EXTRACT_DIR = EDGE_DIR / "extract_v3"
OUT_DIR = EDGE_DIR / "labels"
REPORT_DIR = BASE / "output_v4" / "Validacion_externa" / "Edge-IIoTset"
TMP_DIR = BASE / "cache_v4" / "tmp"

DATASET = "Edge-IIoTset"
RULES_VERSION = "edge_iiotset_atacante@1.0.0"
NORMAL_DIR = "normal"
ATTACK_DIR = "attack"
MITM_STEM = "MITM (ARP spoofing + DNS) Attack"

#: Kali (192.168.0.170), tabla V de Ferrag et al. (2022).
KALI_IP = "192.168.0.170"
#: Equipo físico de la Kali y del cliente legítimo de los sensores (misma MAC en los 23 PCAP).
HOST_MAC = "d8:f2:ca:8e:17:69"
LAB_NET = "192.168.0.%"
SERVICE_UDP_PORTS = (53, 123, 5353, 1900, 67, 68)

#: Nombre del PCAP de ataque -> etiqueta de la taxonomía v4 (familia entre paréntesis).
EDGE_TO_TAXONOMY = {
    "DDoS HTTP Flood Attacks": "DDoS-HTTP_Flood",          # DoS_DDoS
    "DDoS ICMP Flood Attacks": "DDoS-ICMP_Flood",          # DoS_DDoS
    "DDoS TCP SYN Flood Attacks": "DDoS-SYN_Flood",        # DoS_DDoS
    "DDoS UDP Flood Attacks": "DDoS-UDP_Flood",            # DoS_DDoS
    MITM_STEM: "MITM-ArpSpoofing",                         # __NOT_OBSERVABLE__ (sin DNS en la captura)
    "OS Fingerprinting attack": "Recon-OSScan",            # Reconnaissance
    "Port Scanning attack": "Recon-PortScan",              # Reconnaissance
    "Vulnerability scanner attack": "VulnerabilityScan",   # Reconnaissance
    "Password attacks": "DictionaryBruteForce",            # BruteForce
    "SQL injection attack": "SqlInjection",                # Exploit_Injection
    "Uploading attack": "Uploading_Attack",                # Exploit_Injection
    "XSS attacks": "XSS",                                  # Exploit_Injection
    "Ransomware attack": "Backdoor_Malware",               # Malware_C2 (dudoso, ver DOUBTFUL)
}
DOUBTFUL = {
    "Ransomware attack": "La taxonomía no tiene ransomware. En la red se ve la sesión inversa de la "
                         "puerta trasera de Metasploit (víctima -> Kali:4321) y sus reintentos cada "
                         "~10 s: patrón de C2. Se mide como Malware_C2 / Backdoor.",
    MITM_STEM: "Sin ningún flujo DNS en la captura; el ARP lo descarta el extractor. Toda la captura "
               "queda fuera (no observable), como MITM-ArpSpoofing en CICIoT2023.",
}

REASONS = {
    "BENIGNO": "captura normal: no participa la Kali",
    "KALI_EN_NORMAL": "participa la Kali en una captura normal",
    "ATACANTE": "participa la Kali (IP 192.168.0.170 o IP de origen falsificada)",
    "PROPIO_ATACANTE": "tráfico propio de la Kali (mantenimiento, multicast o salida a Internet)",
    "RESPUESTA_A_FALSIFICADA": "respuesta de la víctima a una IP falsificada, en un flujo aparte",
    "NO_OBSERVABLE": "captura MITM: sin flujos DNS; el ARP no es observable como flujo IP",
    "FONDO": "tráfico de fondo: no participa la Kali",
}
EXCLUDED = ("KALI_EN_NORMAL", "PROPIO_ATACANTE", "RESPUESTA_A_FALSIFICADA", "NO_OBSERVABLE", "FONDO")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _lit(values) -> str:
    return "(" + ", ".join(f"'{v}'" if isinstance(v, str) else str(v) for v in values) + ")"


def params() -> dict:
    p = {"rules_version": RULES_VERSION, "host_mac": HOST_MAC, "kali_ip": KALI_IP, "lab_net": LAB_NET,
         "service_udp_ports": list(SERVICE_UDP_PORTS), "edge_to_taxonomy": EDGE_TO_TAXONOMY}
    p["params_hash"] = hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16]
    return p


def attack_label(stem: str) -> str:
    key = stem.strip()
    if key not in EDGE_TO_TAXONOMY:
        raise SystemExit(f"PCAP de ataque sin etiqueta en EDGE_TO_TAXONOMY: {stem!r}")
    return EDGE_TO_TAXONOMY[key]


def label_sql(pq: str, carpeta: str, stem: str) -> str:
    """SELECT con una fila por flujo del Parquet del extractor, en el mismo orden (`fila`)."""
    if carpeta == NORMAL_DIR:
        rule = "CASE WHEN s_att OR d_att THEN 'KALI_EN_NORMAL' ELSE 'BENIGNO' END"
        detailed_attack, label_orig, detailed_orig = "NULL", "'Benign'", "'Benign'"
    else:
        detailed_attack = f"'{attack_label(stem)}'"
        label_orig, detailed_orig = "'Malicious'", "'" + stem.strip().replace("'", "''") + "'"
        if stem.strip() == MITM_STEM:
            rule = "'NO_OBSERVABLE'"
        else:
            rule = """CASE
                WHEN s_att OR d_att THEN
                     CASE WHEN propia AND (multi OR svc_udp OR salida) THEN 'PROPIO_ATACANTE'
                          ELSE 'ATACANTE' END
                WHEN resp_falsa THEN 'RESPUESTA_A_FALSIFICADA'
                ELSE 'FONDO' END"""
    reasons = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in REASONS.items())
    excl = _lit(EXCLUDED)
    lan_src = "(sip LIKE '192.168.%' OR sip LIKE 'fe80:%' OR sip = '0.0.0.0')"
    return f"""
    WITH f AS (
      SELECT file_row_number AS fila, {obs_hash_sql(DATASET)} AS obs_hash,
             "Src MAC" AS smac, "Dst MAC" AS dmac, "Src IP" AS sip, "Dst IP" AS dip,
             "Src Port" AS sport, "Dst Port" AS dport, "Protocol" AS proto
      FROM read_parquet('{pq}', file_row_number=true)),
    e AS (
      SELECT f.*, (smac = '{HOST_MAC}' AND NOT {lan_src}) AS falsificada FROM f),
    falsas AS (SELECT DISTINCT sip AS ip FROM e WHERE falsificada),
    g AS (
      SELECT e.*,
             (sip = '{KALI_IP}' OR falsificada) AS s_att, dip = '{KALI_IP}' AS d_att,
             -- la Kali con su IP real (no falsificada)
             (sip = '{KALI_IP}' OR dip = '{KALI_IP}') AS propia,
             (NOT falsificada AND dip IN (SELECT ip FROM falsas)) AS resp_falsa,
             (dip LIKE '224.%' OR dip LIKE '239.%' OR dip LIKE 'ff0%' OR dip LIKE '%.255'
              OR dmac = 'ff:ff:ff:ff:ff:ff' OR dmac LIKE '01:00:5e%' OR dmac LIKE '33:33%') AS multi,
             (proto = 17 AND (dport IN {_lit(SERVICE_UDP_PORTS)} OR sport IN {_lit(SERVICE_UDP_PORTS)})) AS svc_udp,
             ((sip = '{KALI_IP}' AND NOT dip LIKE '{LAB_NET}')
              OR (dip = '{KALI_IP}' AND NOT sip LIKE '{LAB_NET}')) AS salida
      FROM e),
    r AS (SELECT g.*, {rule} AS correction_rule FROM g)
    SELECT obs_hash, fila, '{DATASET}' AS dataset, '{stem.replace("'", "''")}' AS source_file,
           '{carpeta}' AS carpeta, {label_orig} AS label_orig, {detailed_orig} AS detailed_orig,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE 'Malicious' END AS label_corrected,
           CASE WHEN correction_rule IN {excl} THEN NULL
                WHEN correction_rule = 'BENIGNO' THEN 'Benign' ELSE {detailed_attack} END AS detailed_corrected,
           correction_rule,
           CASE correction_rule {reasons} END AS correction_reason
    FROM r ORDER BY fila"""


def label_file(con, pq: Path, force: bool) -> dict:
    carpeta, stem = pq.parent.name, pq.stem
    out = OUT_DIR / carpeta / f"{stem}.parquet"
    meta_path = OUT_DIR / carpeta / f"{stem}.meta.json"
    guard.assert_writable(str(out))
    guard.safe_mkdir(out.parent)
    ext_meta = json.loads(pq.with_suffix(".meta.json").read_text())
    prm = params()
    if not force and out.exists() and meta_path.exists():
        old = json.loads(meta_path.read_text())
        if old.get("params", {}).get("params_hash") == prm["params_hash"]:
            log(f"{carpeta}/{stem}: ya hecho con los mismos parametros")
            return old
    t0 = time.time()
    tmp = Path(f"{out}.tmp")
    sql = label_sql(str(pq).replace("'", "''"), carpeta, stem)
    con.execute(f"COPY ({sql}) TO '{str(tmp).replace(chr(39), chr(39) * 2)}' (FORMAT parquet, COMPRESSION zstd)")
    q = str(tmp).replace("'", "''")
    n, n_hash = con.execute(f"SELECT count(*), count(DISTINCT obs_hash) FROM read_parquet('{q}')").fetchone()
    if n != ext_meta["flows"]["emitted"]:
        tmp.unlink()
        raise SystemExit(f"{stem}: {n} filas etiquetadas frente a {ext_meta['flows']['emitted']} flujos del extractor")
    rules = dict(con.execute(f"SELECT correction_rule, count(*) FROM read_parquet('{q}') GROUP BY 1").fetchall())
    tmp.replace(out)
    detailed = None if carpeta == NORMAL_DIR else attack_label(stem)
    meta = {
        "dataset": DATASET, "source_file": stem, "carpeta": carpeta, "params": prm,
        "detailed_corrected": detailed or "Benign",
        "familia": taxonomy.map_detailed_label(detailed or "Benign")[0],
        "dudoso": DOUBTFUL.get(stem.strip()),
        "input": {"parquet": str(pq), "pcap": ext_meta["input"]["path"],
                  "pcap_sha256": ext_meta["input"]["sha256"],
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
    log(f"{carpeta}/{stem}: {n:,} flujos, se quedan {meta['kept']:,}, excluidos {meta['excluded']:,} "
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
    metas = [json.loads(p.read_text()) for p in sorted(OUT_DIR.glob("*/*.meta.json"))]
    if not metas:
        raise SystemExit("no hay etiquetas todavía")
    rules_seen = sorted({k for m in metas for k in m["rules"]})
    tot = {"pcap": len(metas), "flujos": sum(m["n_flows"] for m in metas),
           "kept": sum(m["kept"] for m in metas)}
    tot["excluded"] = tot["flujos"] - tot["kept"]
    fam = {}
    for m in metas:
        d = fam.setdefault(m["familia"], {"pcap": 0, "flujos": 0, "kept": 0})
        d["pcap"] += 1
        d["flujos"] += m["n_flows"]
        d["kept"] += m["kept"]
    dup = sum(m["obs_hash_duplicates"] for m in metas)
    rep = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "params": params(), "totals": tot,
           "obs_hash_duplicates": dup, "por_familia": fam,
           "por_archivo": {f"{m['carpeta']}/{m['source_file']}": {k: m[k] for k in
                           ("detailed_corrected", "familia", "n_flows", "kept", "excluded", "rules", "dudoso")}
                           for m in metas}}
    guard.safe_mkdir(REPORT_DIR)
    guard.safe_write_text(str(REPORT_DIR / "etiquetas.json"), json.dumps(rep, indent=2, ensure_ascii=False))

    def pct(a, b):
        return f"{100 * a / b:.1f}" if b else "-"
    L = ["# Edge-IIoTset: etiquetado por atacante (validación externa)", "",
         f"Generado: {rep['generated']}. Reglas `{RULES_VERSION}` (hash `{rep['params']['params_hash']}`). "
         f"Atacante: Kali `{KALI_IP}` o IP de origen falsificada desde `{HOST_MAC}`.", "",
         f"- PCAP: {tot['pcap']}; flujos: {tot['flujos']:,}; se quedan {tot['kept']:,} "
         f"({pct(tot['kept'], tot['flujos'])} %); excluidos {tot['excluded']:,}.",
         f"- `obs_hash` repetidos dentro de un archivo: {dup:,}.", "",
         "## Por familia", "", "| Familia | PCAP | Flujos | Se quedan |", "|---|---:|---:|---:|"]
    for f, d in sorted(fam.items(), key=lambda x: -x[1]["kept"]):
        L.append(f"| `{f}` | {d['pcap']} | {d['flujos']:,} | {d['kept']:,} |")
    L += ["", "## Por archivo", "",
          "| Archivo | Etiqueta v4 | Flujos | Se quedan | " + " | ".join(rules_seen) + " |",
          "|---|---|---:|---:|" + "---:|" * len(rules_seen)]
    for m in sorted(metas, key=lambda m: (m["carpeta"], m["source_file"])):
        L.append(f"| {m['carpeta']}/{m['source_file']} | {m['detailed_corrected']} | {m['n_flows']:,} | "
                 f"{m['kept']:,} | " + " | ".join(f"{m['rules'].get(k, 0):,}" for k in rules_seen) + " |")
    L += ["", "## Reglas", ""] + [f"- `{k}`: {v}{' (excluido)' if k in EXCLUDED else ''}." for k, v in REASONS.items()]
    L += ["", "## Decisiones dudosas", ""] + [f"- {k}: {v}" for k, v in DOUBTFUL.items()]
    guard.safe_write_text(str(REPORT_DIR / "etiquetas.md"), "\n".join(L) + "\n")
    log(f"informe en {REPORT_DIR}/etiquetas.md")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="label_edge_iiotset", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("label", help="etiquetar los PCAP extraídos de Edge-IIoTset")
    a.add_argument("--only", action="append", metavar="STEM", help="solo este PCAP (repetible)")
    a.add_argument("--force", action="store_true")
    a.add_argument("--memory-limit", default="6GB")
    a.add_argument("--threads", type=int, default=6)
    a.set_defaults(fn=cmd_label)
    r = sub.add_parser("report", help="rehacer el informe desde los JSON laterales")
    r.set_defaults(fn=cmd_report)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

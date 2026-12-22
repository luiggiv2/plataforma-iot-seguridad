"""CLI de extractor_v4.

    python -m extractor_v4 extract   -i captura.pcap -o salida/
    python -m extractor_v4 extract   -i captura.pcap -o salida/ --mode legacy_v2 --format csv
    tcpdump -i en0 -U -w - | python -m extractor_v4 live --stdin -o salida/
    python -m extractor_v4 reextract --plan plan.csv -o salida/
    python -m extractor_v4 contract  --markdown
    python -m extractor_v4 slice     -i grande.pcapng -o tramo.pcap -n 1000000
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from . import EXTRACTOR_VERSION
from .contract import DEFAULTS, MODE_LEGACY, MODE_V3, contract_markdown
from .flow_v3 import FlowConfig


def _add_cfg(p):
    g = p.add_argument_group("parametros del contrato cicflow_base_v3 (cambiarlos queda registrado en el JSON lateral)")
    g.add_argument("--idle-timeout", type=float, default=DEFAULTS["idle_timeout_s"], help="segundos de inactividad (120)")
    g.add_argument("--active-timeout", type=float, default=DEFAULTS["active_timeout_s"], help="duracion maxima de un flujo; 0 = sin limite (1800)")
    g.add_argument("--no-tcp-close", action="store_true", help="no cerrar por FIN/RST (como el extractor legado)")
    g.add_argument("--tcp-close-linger", type=float, default=DEFAULTS["tcp_close_linger_s"], help="margen tras FIN/RST para paquetes de cola (1.0)")
    g.add_argument("--syn-split", action="store_true",
                   help="partir el flujo ante un SYN nuevo con otra secuencia (desactivado por defecto desde el contrato 3.1.0)")
    g.add_argument("--no-syn-split", action="store_true", help="no partir ante SYN nuevo (ya es el defecto; se acepta por compatibilidad)")
    g.add_argument("--activity-timeout", type=float, default=DEFAULTS["activity_timeout_s"], help="umbral activo/inactivo (5.0)")
    g.add_argument("--ddof", type=int, choices=(0, 1), default=DEFAULTS["ddof"], help="1 = muestral, como CICFlowMeter (defecto); 0 = poblacional, como el legado")
    g.add_argument("--zero-duration-rates", choices=("zero", "nan"), default=DEFAULTS["zero_duration_rates"])
    g.add_argument("--max-active-flows", type=int, default=DEFAULTS["max_active_flows"])


def _syn_split(a) -> bool:
    if getattr(a, "syn_split", False) and getattr(a, "no_syn_split", False):
        raise SystemExit("--syn-split y --no-syn-split son incompatibles")
    return bool(getattr(a, "syn_split", False))


def _cfg(a, **over) -> FlowConfig:
    c = FlowConfig(idle_timeout_s=a.idle_timeout, active_timeout_s=a.active_timeout,
                   tcp_close=not a.no_tcp_close, tcp_close_linger_s=a.tcp_close_linger,
                   split_on_new_syn=_syn_split(a), activity_timeout_s=a.activity_timeout,
                   ddof=a.ddof, zero_duration_rates=a.zero_duration_rates,
                   max_active_flows=a.max_active_flows)
    for k, v in over.items():
        setattr(c, k, v)
    return c


def _add_label(p):
    g = p.add_argument_group("etiquetado (una sola via)")
    g.add_argument("--label", help="Label para todos los flujos del archivo")
    g.add_argument("--detailed-label", help="Detailed_Label (por defecto, igual que --label)")
    g.add_argument("--label-rules", help="JSON de reglas por IP/puerto/protocolo/ventana temporal")
    g.add_argument("--labeler", help="gancho propio: paquete.modulo:funcion")


def _formats(s: str):
    return tuple(x.strip() for x in s.split(",") if x.strip())


def cmd_extract(a) -> int:
    from .extractor import extract_file
    from .labeling import build_labeler
    if os.path.isdir(a.input):
        files = sorted(set(glob.glob(os.path.join(a.input, "**/*.pcap"), recursive=True)
                           + glob.glob(os.path.join(a.input, "**/*.pcapng"), recursive=True)))
        base = os.path.abspath(a.input)
    else:
        files, base = [a.input], None
    if not files:
        print("No se encontraron PCAP/PCAPNG", file=sys.stderr)
        return 1
    rc = 0
    for f in files:
        out_dir = a.output
        if base:
            rel = os.path.dirname(os.path.relpath(f, base))
            out_dir = os.path.join(a.output, rel)
        labeler = build_labeler(a.label, a.detailed_label, a.label_rules, a.labeler, a.mode)
        try:
            m = extract_file(f, out_dir, a.mode, _cfg(a), _formats(a.format), labeler,
                             max_packets=a.max_packets, max_flows=a.max_flows,
                             capture_id=a.capture_id, workers=a.workers,
                             hash_input=not a.no_hash, legacy_timeout=a.legacy_timeout)
        except Exception as e:
            print(f"[extractor_v4] ERROR {f}: {type(e).__name__}: {e}", file=sys.stderr)
            rc = 2
            continue
        print(json.dumps({"input": f, "flows": m["flows"]["emitted"], "packets": m["packets"]["read"],
                          "dropped": m["packets"]["dropped"], "outputs": m["outputs"],
                          "sidecar": m["sidecar"], "performance": m["performance"]}, ensure_ascii=False))
    return rc


def cmd_live(a) -> int:
    from .labeling import build_labeler
    from .live import run_live
    if not a.stdin and not a.fifo:
        print("live necesita --stdin o --fifo RUTA", file=sys.stderr)
        return 1
    src = sys.stdin.buffer if a.stdin else open(a.fifo, "rb")
    labeler = build_labeler(a.label, a.detailed_label, a.label_rules, a.labeler, MODE_V3)
    m = run_live(src, a.output, a.name, _cfg(a, scan_interval_s=1.0), _formats(a.format),
                 a.emit_interval, labeler, sys.stdout if a.jsonl else None, a.clock,
                 a.capture_id, a.max_packets, install_signals=True)
    print(json.dumps({"flows": m["flows"]["emitted"], "packets": m["packets"]["read"],
                      "outputs": m["outputs"], "sidecar": m["sidecar"]}, ensure_ascii=False),
          file=sys.stderr)
    return 0


def cmd_reextract(a) -> int:
    from .reextract import run_plan
    s = run_plan(a.plan, a.output, a.mode, _cfg(a), _formats(a.format), a.pcap_root,
                 hash_input=not a.no_hash, max_files=a.max_files,
                 log=lambda m: print(m, file=sys.stderr), keep_cut=a.keep_cut)
    print(json.dumps(s, ensure_ascii=False, indent=2))
    return 0 if not s["error"] else 2


def cmd_contract(a) -> int:
    if a.markdown:
        print(contract_markdown())
    else:
        from .contract import V3_COLUMNS, CONTRACT_V3, CONTRACT_V3_VERSION
        print(json.dumps({"contract": CONTRACT_V3, "version": CONTRACT_V3_VERSION, "defaults": DEFAULTS,
                          "columns": [c.__dict__ for c in V3_COLUMNS]}, ensure_ascii=False, indent=2))
    return 0


def cmd_slice(a) -> int:
    from .sources import write_pcap_slice
    if os.path.exists(a.output):
        print(f"ya existe {a.output}; no se sobrescribe", file=sys.stderr)
        return 1
    n = write_pcap_slice(a.input, a.output, a.packets)
    print(json.dumps({"written_packets": n, "output": os.path.abspath(a.output)}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="extractor_v4", description=f"Extractor de flujos v{EXTRACTOR_VERSION}. Nunca borra ni modifica sus entradas.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("extract", help="PCAP/PCAPNG (archivo o carpeta) -> CSV/Parquet + JSON lateral")
    p.add_argument("-i", "--input", required=True)
    p.add_argument("-o", "--output", required=True, help="carpeta de salida")
    p.add_argument("--mode", choices=(MODE_V3, MODE_LEGACY), default=MODE_V3)
    p.add_argument("--format", default="csv,parquet")
    p.add_argument("--max-packets", type=int, help="leer solo los primeros N paquetes (tramo)")
    p.add_argument("--max-flows", type=int, help="dejar de leer al cerrar N flujos")
    p.add_argument("--workers", type=int, default=1, help="procesos para un mismo archivo (solo cicflow_base_v3)")
    p.add_argument("--capture-id")
    p.add_argument("--no-hash", action="store_true", help="no calcular el SHA-256 de la entrada")
    p.add_argument("--legacy-timeout", type=float, default=120, help="timeout del modo legacy_v2")
    _add_cfg(p)
    _add_label(p)
    p.set_defaults(fn=cmd_extract)

    p = sub.add_parser("live", help="flujo pcap en vivo por stdin o FIFO")
    p.add_argument("--stdin", action="store_true")
    p.add_argument("--fifo")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--name", default="live", help="nombre base de los archivos de salida")
    p.add_argument("--format", default="csv")
    p.add_argument("--emit-interval", type=float, default=5.0, help="segundos entre volcados")
    p.add_argument("--jsonl", action="store_true", help="ademas, una linea JSON por flujo en stdout")
    p.add_argument("--clock", choices=("wall", "packet"), default="wall")
    p.add_argument("--capture-id")
    p.add_argument("--max-packets", type=int)
    _add_cfg(p)
    _add_label(p)
    p.set_defaults(fn=cmd_live)

    p = sub.add_parser("reextract", help="reextraccion dirigida por cuotas, reanudable")
    p.add_argument("--plan", required=True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--mode", choices=(MODE_V3, MODE_LEGACY), default=MODE_V3)
    p.add_argument("--format", default="parquet")
    p.add_argument("--pcap-root", help="raiz para rutas relativas del plan (p. ej. el disco externo)")
    p.add_argument("--max-files", type=int, help="procesar como mucho N archivos en esta ejecucion")
    p.add_argument("--keep-cut", action="store_true", help="escribir tambien los flujos abiertos al cortar (Close Reason = cut)")
    p.add_argument("--no-hash", action="store_true")
    _add_cfg(p)
    p.set_defaults(fn=cmd_reextract)

    p = sub.add_parser("contract", help="imprime el contrato cicflow_base_v3")
    p.add_argument("--markdown", action="store_true")
    p.set_defaults(fn=cmd_contract)

    p = sub.add_parser("slice", help="copia los primeros N paquetes a un pcap nuevo")
    p.add_argument("-i", "--input", required=True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("-n", "--packets", type=int, required=True)
    p.set_defaults(fn=cmd_slice)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)

"""Mediciones reproducibles: rendimiento y diferencias legacy_v2 frente a cicflow_base_v3.

    python -m extractor_v4.measure perf -i captura.pcapng -o salidas/ --max-packets 2000000 --workers 1,2,4
    python -m extractor_v4.measure diff -i captura.pcap -o salidas/

Cada extraccion corre en un proceso aparte para que el RSS maximo sea el suyo.
Los resultados se guardan en JSON y se imprimen como tablas Markdown.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_CHILD = r"""
import json, sys
sys.path.insert(0, {root!r})
from extractor_v4.extractor import extract_file
from extractor_v4.flow_v3 import FlowConfig
kw = json.loads({kw!r})
cfg = FlowConfig(**kw.pop("cfg", {{}}))
m = extract_file(kw.pop("pcap"), kw.pop("out"), cfg=cfg, **kw)
print("@@" + json.dumps(m, default=str))
"""


def run_child(pcap, out, **kw) -> dict:
    kw.update(pcap=pcap, out=out)
    code = _CHILD.format(root=HERE, kw=json.dumps(kw))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-2000:])
    line = [l for l in r.stdout.splitlines() if l.startswith("@@")][-1]
    return json.loads(line[2:])


def cmd_perf(a):
    size = os.path.getsize(a.input)
    name = os.path.basename(a.input)
    runs = []
    variants = [("legacy_v2", 1)] + [("cicflow_base_v3", int(w)) for w in a.workers.split(",")]
    for mode, w in variants:
        out = os.path.join(a.output, f"perf_{mode}_w{w}")
        m = run_child(a.input, out, mode=mode, formats=a.format.split(","), max_packets=a.max_packets,
                      workers=w, hash_input=False, out_stem=f"perf_{len(runs)}")
        p = m["performance"]
        rss = p.get("peak_rss_mb") or max(p.get("peak_rss_mb_per_worker", [0]))
        runs.append({"file": name, "file_mb": round(size / 1e6, 1), "mode": mode, "workers": w,
                     "packets": m["packets"]["read"], "flows": m["flows"]["emitted"],
                     "seconds": p["seconds_extract"], "packets_per_s": p["packets_per_s"],
                     "bytes_read": m["capture"].get("bytes_read"),
                     "peak_rss_mb_max_process": rss,
                     "rss_total_mb": round(sum(p.get("peak_rss_mb_per_worker", [rss])) + p.get("peak_rss_mb_parent", 0), 1),
                     "read_whole_file": m["capture"]["read_whole_file"],
                     "used_per_shard": m["packets"].get("used_per_shard"),
                     "out_bytes": {k: os.path.getsize(v) for k, v in m["outputs"].items()}})
    res = {"input": a.input, "max_packets": a.max_packets, "formats": a.format, "runs": runs}
    os.makedirs(a.output, exist_ok=True)
    with open(os.path.join(a.output, f"perf_{os.path.splitext(name)[0].replace(' ', '_')}.json"), "w") as f:
        json.dump(res, f, indent=2)
    # el modo legado lee con dpkt y no cuenta bytes: se usa el tramo que leyo v3 (mismos paquetes)
    nbytes = next((r["bytes_read"] for r in runs if r["bytes_read"]), None)
    for r in runs:
        r["gb_per_hour"] = round(nbytes / 1e9 / r["seconds"] * 3600, 1) if nbytes else None
    res = {"input": a.input, "max_packets": a.max_packets, "formats": a.format, "bytes_in_slice": nbytes, "runs": runs}
    with open(os.path.join(a.output, f"perf_{os.path.splitext(name)[0].replace(' ', '_')}.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"Tramo leido: {nbytes / 1e6:,.0f} MB" if nbytes else "")
    print("| Archivo | Modo | Procesos | Paquetes | Flujos | Segundos | Paquetes/s | GB/h | RSS max. por proceso (MB) | RSS sumado (MB) | Paquetes por particion |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in runs:
        print(f"| {r['file']} | {r['mode']} | {r['workers']} | {r['packets']:,} | {r['flows']:,} | {r['seconds']:.1f} | "
              f"{r['packets_per_s']:,.0f} | {r['gb_per_hour']} | {r['peak_rss_mb_max_process']:.0f} | {r['rss_total_mb']:.0f} | {r['used_per_shard'] or ''} |")


def cmd_diff(a):
    import numpy as np
    import pandas as pd
    from .contract import LEGACY_COLUMNS, V3_BASE_FEATURES, V3_RATE_COLUMNS
    name = os.path.splitext(os.path.basename(a.input))[0].replace(" ", "_")
    common = dict(formats=["parquet"], max_packets=a.max_packets, hash_input=False)
    ml = run_child(a.input, os.path.join(a.output, "diff_legacy"), mode="legacy_v2", out_stem=name, **common)
    mv = run_child(a.input, os.path.join(a.output, "diff_v3"), out_stem=name, **common)
    mb = run_child(a.input, os.path.join(a.output, "diff_v3_limites_legados"), out_stem=name,
                   cfg={"tcp_close": False, "split_on_new_syn": False, "active_timeout_s": 0}, **common)
    L = pd.read_parquet(ml["outputs"]["parquet"])
    V = pd.read_parquet(mv["outputs"]["parquet"])
    B = pd.read_parquet(mb["outputs"]["parquet"])
    res = {"input": a.input, "max_packets": a.max_packets,
           "flows": {"legacy_v2": len(L), "cicflow_base_v3": len(V), "v3_con_limites_legados": len(B)},
           "close_reasons_v3": mv["flows"]["close_reasons"],
           "packets": {"legacy_used": ml["packets"]["used"], "v3_used": mv["packets"]["used"],
                       "legacy_dropped": ml["packets"]["dropped"], "v3_dropped": mv["packets"]["dropped"]}}

    # --- flujos de un paquete y tasas ---
    l1 = L[(L["Tot Fwd Pkts"] + L["Tot Bwd Pkts"]) == 1]
    l0 = L[L["Flow Duration"] == 0]
    v1 = V[V["is_single_packet"] == 1]
    v0 = V[V["is_zero_duration"] == 1]
    res["single_packet"] = {
        "legacy_single_packet_flows": int(len(l1)),
        "legacy_zero_duration_flows": int(len(l0)),
        "legacy_zero_duration_with_Flow_Byts_s_ge_1e9": int((l0["Flow Byts/s"] >= 1e9).sum()),
        "legacy_max_Flow_Byts_s": float(L["Flow Byts/s"].max()),
        "legacy_max_Flow_Pkts_s": float(L["Flow Pkts/s"].max()),
        "v3_single_packet_flows": int(len(v1)),
        "v3_zero_duration_flows": int(len(v0)),
        "v3_zero_duration_with_all_rates_zero": int((v0[V3_RATE_COLUMNS] == 0).all(axis=1).sum()),
        "v3_single_packet_with_all_rates_zero": int((v1[V3_RATE_COLUMNS] == 0).all(axis=1).sum()),
        "v3_max_Flow_Byts_s": float(V["Flow Byts/s"].max()),
        "v3_max_Flow_Pkts_s": float(V["Flow Pkts/s"].max()),
        "v3_flows_with_any_rate_ge_1e9": int((V[V3_RATE_COLUMNS] >= 1e9).any(axis=1).sum()),
    }

    # --- comparacion pareada: mismos flujos (limites legados), semantica nueva ---
    L = L.copy()
    L["_rank"] = L.groupby("Flow ID").cumcount()
    B = B.sort_values(["Flow ID", "Flow Start Us"], kind="stable").copy()
    B["_rank"] = B.groupby("Flow ID").cumcount()
    P = L.merge(B, on=["Flow ID", "_rank"], suffixes=("_l", "_v"))
    ok = (P["Tot Fwd Pkts_l"] == P["Tot Fwd Pkts_v"]) & (P["Tot Bwd Pkts_l"] == P["Tot Bwd Pkts_v"])
    res["paired"] = {"legacy_flows": len(L), "v3_boundary_flows": len(B), "paired": int(len(P)),
                     "paired_same_packet_counts": int(ok.sum())}
    P = P[ok]
    cols = []
    for c in V3_BASE_FEATURES:
        if c == "Protocol":
            continue
        x = P[c + "_l"].astype(float).to_numpy()
        y = P[c + "_v"].astype(float).to_numpy()
        # "cambia" = diferencia relativa > 0,1 % (y > 2 us en columnas de tiempo, que el
        # legado calcula en coma flotante y v3 en microsegundos enteros)
        tol = 1e-3 * np.maximum(np.abs(x), np.abs(y)) + (2.0 if ("IAT" in c or "Duration" in c or "Active" in c or "Idle" in c) else 1e-9)
        ch = np.abs(x - y) > tol
        d = {"column": c, "pct_flows_changed": round(100 * ch.mean(), 2) if len(P) else 0.0,
             "legacy_median": float(np.median(x)), "v3_median": float(np.median(y)),
             "legacy_mean": float(x.mean()), "v3_mean": float(y.mean()),
             "legacy_max": float(x.max()), "v3_max": float(y.max()),
             "median_abs_diff_changed": float(np.median(np.abs(x - y)[ch])) if ch.any() else 0.0}
        cols.append(d)
    res["columns"] = cols
    # --- distribucion con los limites de flujo por defecto de v3 ---
    dist = []
    Lf = pd.read_parquet(ml["outputs"]["parquet"])
    for c in V3_BASE_FEATURES:
        if c == "Protocol":
            continue
        dist.append({"column": c, "legacy_median": float(Lf[c].median()), "v3_median": float(V[c].median()),
                     "legacy_mean": float(Lf[c].astype(float).mean()), "v3_mean": float(V[c].astype(float).mean()),
                     "legacy_p99": float(Lf[c].quantile(0.99)), "v3_p99": float(V[c].quantile(0.99))})
    res["distribution_default_boundaries"] = dist
    os.makedirs(a.output, exist_ok=True)
    with open(os.path.join(a.output, f"diff_{name}.json"), "w") as f:
        json.dump(res, f, indent=2)

    print(f"Flujos: legacy_v2 = {len(Lf):,}; cicflow_base_v3 = {len(V):,}; v3 con limites legados = {len(B):,}")
    print(f"Motivos de cierre v3: {res['close_reasons_v3']}")
    print(f"Pareados con los mismos paquetes: {res['paired']['paired_same_packet_counts']:,} de {len(Lf):,}")
    print(json.dumps(res["single_packet"], indent=1))
    g = lambda v: f"{v:,.4g}"
    print("\n| Columna | % flujos que cambian | Mediana legacy | Mediana v3 | Media legacy | Media v3 | Max legacy | Max v3 |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for d in cols:
        print(f"| `{d['column']}` | {d['pct_flows_changed']:.1f} | {g(d['legacy_median'])} | {g(d['v3_median'])} | "
              f"{g(d['legacy_mean'])} | {g(d['v3_mean'])} | {g(d['legacy_max'])} | {g(d['v3_max'])} |")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="extractor_v4.measure")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("perf")
    p.add_argument("-i", "--input", required=True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--max-packets", type=int)
    p.add_argument("--workers", default="1")
    p.add_argument("--format", default="parquet")
    p.set_defaults(fn=cmd_perf)
    p = sub.add_parser("diff")
    p.add_argument("-i", "--input", required=True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--max-packets", type=int)
    p.set_defaults(fn=cmd_diff)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()

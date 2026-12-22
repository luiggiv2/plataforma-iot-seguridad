"""
Datos sintéticos para las pruebas del pipeline v4.

Se fabrica un árbol `Entrenamiento/` en miniatura con las tres fuentes y sus rarezas
reales: nombres cortos (extractor Python, std poblacional, tasas con 1e-9) frente a
nombres largos (CICFlowMeter Java, std muestral), columnas enteras en unos CSV y
decimales en otros, `Label="-"`, un archivo que es subconjunto exacto de otro y familias
de ataque que solo aparecen en archivos del final del orden alfabético.

Nada de esto lee datos reales ni toca los datos originales.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[2]          # Datasets_IoT
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from training_v4 import schema, sources  # noqa: E402

CANON_TO_LONG = {}
for _alias, _canon in schema.ALIAS_TO_CANONICAL.items():
    CANON_TO_LONG.setdefault(_canon, _alias)


def simulate_flows(n: int, seed: int, extractor: str, label: str, detailed: str, t0: str,
                   span_minutes: int = 40, attack_shift: float = 0.0, repeat: float = 0.0,
                   ip_prefix: str = "10.0.0.") -> tuple[pd.DataFrame, dict]:
    """Simula flujos paquete a paquete y devuelve (CSV con nombres cortos, verdad de terreno)."""
    rng = np.random.default_rng(seed)
    ddof = 0 if extractor == schema.EXTRACTOR_PYTHON else 1
    start = pd.Timestamp(t0)
    rows, truth = [], {}
    for i in range(n):
        proto = int(rng.choice([6, 17], p=[0.7, 0.3]))
        nf = int(rng.integers(1, 6))
        nb = int(rng.integers(0, 5))
        if extractor == schema.EXTRACTOR_JAVA:
            nf, nb = max(nf, 2), max(nb, 1)
        base = 60 + attack_shift * 400
        fl = rng.integers(base, base + 300, size=nf).astype(float)
        bl = rng.integers(60, 900, size=nb).astype(float)
        if extractor == schema.EXTRACTOR_JAVA:          # longitudes de payload: pueden ser 0
            fl = np.maximum(fl - 66, 0)
            bl = np.maximum(bl - 66, 0)
        ft = np.sort(rng.uniform(0, 2.0, size=nf)) if nf > 1 else np.array([0.0])
        bt = np.sort(rng.uniform(0, 2.0, size=nb))
        allt = np.sort(np.concatenate([ft, bt]))
        al = np.concatenate([fl, bl])
        dur = float(allt[-1] - allt[0]) if len(allt) > 1 else 0.0
        safe = max(dur, 1e-9)

        def st(a):
            return float(np.std(a, ddof=ddof)) if len(a) > ddof else 0.0

        def iat(t):
            if len(t) < 2:
                return 0.0, 0.0, 0.0, 0.0, 0.0
            d = np.diff(t) * 1e6
            return float(d.sum()), float(d.mean()), (float(np.std(d, ddof=ddof)) if len(d) > ddof else 0.0), float(d.max()), float(d.min())

        fi, f_i, b_i = iat(allt), iat(ft), iat(bt)
        syn = int(rng.integers(0, 3)) if proto == 6 else 0
        ack = int(rng.integers(0, nf + nb + 1)) if proto == 6 else 0
        rst = int(rng.integers(0, 2)) if proto == 6 else 0
        sport, dport = int(rng.integers(1024, 65000)), int(rng.choice([23, 53, 80, 443, 8080]))
        src, dst = f"{ip_prefix}{rng.integers(2, 250)}", f"192.168.1.{rng.integers(2, 250)}"
        ts = start + pd.Timedelta(seconds=float(rng.uniform(0, span_minutes * 60)))
        if extractor == schema.EXTRACTOR_PYTHON:
            ts_s = ts.strftime("%d/%m/%Y %H:%M:%S")
            rates = [al.sum() / safe, len(al) / safe, nf / safe, nb / safe]
            init_f = float(rng.integers(1000, 65535)) if proto == 6 else -1.0
            init_b = float(rng.integers(1000, 65535)) if (proto == 6 and nb > 0) else -1.0
            bulk = [0.0] * 6
            sub = [nf, fl.sum(), nb, bl.sum()]
        else:
            ts_s = ts.strftime("%d/%m/%Y %I:%M:%S %p")
            rates = [al.sum() / dur, len(al) / dur, nf / dur, nb / dur] if dur > 0 else [np.inf] * 4
            init_f = float(rng.integers(1000, 65535)) if proto == 6 else 0.0
            init_b = float(rng.integers(1000, 65535)) if proto == 6 else 0.0
            bulk = [float(rng.integers(0, 500)) for _ in range(6)]
            sub = [0, int(fl.sum() // 2), 0, int(bl.sum() // 2)]
        fid = f"{src}-{dst}-{sport}-{dport}-{proto}"
        r = {
            "Flow ID": fid, "Src IP": src, "Src Port": sport, "Dst IP": dst, "Dst Port": dport,
            "Protocol": proto, "Timestamp": ts_s, "Flow Duration": dur * 1e6,
            "Tot Fwd Pkts": nf, "Tot Bwd Pkts": nb, "TotLen Fwd Pkts": fl.sum(), "TotLen Bwd Pkts": bl.sum(),
            "Fwd Pkt Len Max": fl.max(), "Fwd Pkt Len Min": fl.min(), "Fwd Pkt Len Mean": fl.mean(), "Fwd Pkt Len Std": st(fl),
            "Bwd Pkt Len Max": bl.max() if nb else 0.0, "Bwd Pkt Len Min": bl.min() if nb else 0.0,
            "Bwd Pkt Len Mean": bl.mean() if nb else 0.0, "Bwd Pkt Len Std": st(bl),
            "Flow Byts/s": rates[0], "Flow Pkts/s": rates[1],
            "Flow IAT Mean": fi[1], "Flow IAT Std": fi[2], "Flow IAT Max": fi[3], "Flow IAT Min": fi[4],
            "Fwd IAT Tot": f_i[0], "Fwd IAT Mean": f_i[1], "Fwd IAT Std": f_i[2], "Fwd IAT Max": f_i[3], "Fwd IAT Min": f_i[4],
            "Bwd IAT Tot": b_i[0], "Bwd IAT Mean": b_i[1], "Bwd IAT Std": b_i[2], "Bwd IAT Max": b_i[3], "Bwd IAT Min": b_i[4],
            "Fwd PSH Flags": 0, "Bwd PSH Flags": 0, "Fwd URG Flags": 0, "Bwd URG Flags": 0,
            "Fwd Header Len": 20 * nf, "Bwd Header Len": 20 * nb, "Fwd Pkts/s": rates[2], "Bwd Pkts/s": rates[3],
            "Pkt Len Min": al.min(), "Pkt Len Max": al.max(), "Pkt Len Mean": al.mean(), "Pkt Len Std": st(al),
            "Pkt Len Var": float(np.var(al, ddof=ddof)) if len(al) > ddof else 0.0,
            "FIN Flag Cnt": 0, "SYN Flag Cnt": syn, "RST Flag Cnt": rst, "PSH Flag Cnt": 0, "ACK Flag Cnt": ack,
            "URG Flag Cnt": 0, "CWE Flag Count": 0, "ECE Flag Cnt": 0,
            "Down/Up Ratio": nb / nf, "Pkt Size Avg": al.mean(),
            "Fwd Seg Size Avg": fl.mean(), "Bwd Seg Size Avg": bl.mean() if nb else 0.0,
            "Fwd Byts/b Avg": bulk[0], "Fwd Pkts/b Avg": bulk[1], "Fwd Blk Rate Avg": bulk[2],
            "Bwd Byts/b Avg": bulk[3], "Bwd Pkts/b Avg": bulk[4], "Bwd Blk Rate Avg": bulk[5],
            "Subflow Fwd Pkts": sub[0], "Subflow Fwd Byts": sub[1], "Subflow Bwd Pkts": sub[2], "Subflow Bwd Byts": sub[3],
            "Init Fwd Win Byts": init_f, "Init Bwd Win Byts": init_b, "Fwd Act Data Pkts": nf, "Fwd Seg Size Min": 20,
            "Active Mean": 0.0, "Active Std": 0.0, "Active Max": 0.0, "Active Min": 0.0,
            "Idle Mean": 0.0, "Idle Std": 0.0, "Idle Max": 0.0, "Idle Min": 0.0,
            "Label": label, "Detailed_Label": detailed,
        }
        truth[fid] = {"fwd_std_sample": float(np.std(fl, ddof=1)) if nf > 1 else 0.0,
                      "all_std_sample": float(np.std(al, ddof=1)) if len(al) > 1 else 0.0,
                      "flow_iat_std_sample": float(np.std(np.diff(allt) * 1e6, ddof=1)) if len(allt) > 2 else 0.0,
                      "nf": nf, "nb": nb, "dur": dur, "proto": proto, "fwd_seg_avg": float(fl.mean()),
                      "tot_fwd_len": float(fl.sum())}
        rows.append(r)
        if repeat and rng.random() < repeat:           # mismo vector, otra observación
            for k in range(int(rng.integers(1, 6))):
                r2 = dict(r)
                r2["Src Port"] = sport + k + 1
                r2["Flow ID"] = f"{src}-{dst}-{sport + k + 1}-{dport}-{proto}"
                truth[r2["Flow ID"]] = truth[fid]
                rows.append(r2)
    return pd.DataFrame(rows), truth


def to_long_names(df: pd.DataFrame) -> pd.DataFrame:
    return df.rename(columns={c: CANON_TO_LONG[c] for c in df.columns if c in CANON_TO_LONG})


CICIOT_FILES = [   # (archivo, Label, Detailed_Label, desplazamiento de ataque)
    ("BenignTraffic", "Benign", "Benign", 0.0), ("BenignTraffic1", "Benign", "Benign", 0.0),
    ("DDoS-SYN_Flood", "Malicious", "DDoS-SYN_Flood", 1.0), ("DDoS-UDP_Flood", "Malicious", "DDoS-UDP_Flood", 1.2),
    ("MITM-ArpSpoofing", "Malicious", "MITM-ArpSpoofing", 0.1), ("Mirai-greeth_flood", "Malicious", "Mirai-greeth_flood", 1.5),
    ("Recon-PortScan", "Malicious", "Recon-PortScan", 2.0), ("SqlInjection", "Malicious", "SqlInjection", 2.5),
    ("XSS", "Malicious", "XSS", 2.7),
]


def build_tree(root: Path) -> dict:
    """Escribe el árbol sintético y devuelve la verdad de terreno por Flow ID."""
    truth: dict = {}
    d = root / "cciot2023_cicflow_labeled"
    d.mkdir(parents=True)
    for i, (name, lab, det, shift) in enumerate(CICIOT_FILES):
        df, t = simulate_flows(500, 100 + i, schema.EXTRACTOR_PYTHON, lab, det, "2022-10-07 10:00:00",
                               span_minutes=58, attack_shift=shift, repeat=0.3, ip_prefix=f"10.{i}.0.")
        truth.update(t)
        if i % 2 == 0:      # defecto 7: en unos CSV las columnas son enteras y en otros decimales
            for c in ("TotLen Fwd Pkts", "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Init Fwd Win Byts"):
                df[c] = df[c].astype(int)
        df.to_csv(d / f"{name}.csv", index=False)
    d = root / "iot23_cicflow_labeled"
    d.mkdir()
    caps = []
    for i in range(9):
        parts = []
        b, t = simulate_flows(220, 200 + i, schema.EXTRACTOR_PYTHON, "Benign", "-" if i % 2 else "Benign",
                              f"2018-0{1 + i}-10 08:00:00", repeat=0.4, ip_prefix=f"172.16.{i}.")
        truth.update(t)
        parts.append(b)
        if i < 7:
            det = ["PartOfAHorizontalPortScan", "C&C", "DDoS", "Okiru", "C&C-HeartBeat", "Attack", "PartOfAHorizontalPortScan"][i]
            m, t = simulate_flows(260, 300 + i, schema.EXTRACTOR_PYTHON, "Malicious", det, f"2018-0{1 + i}-10 09:00:00",
                                  attack_shift=1.0 + i * 0.3, repeat=0.6, ip_prefix=f"172.17.{i}.")
            truth.update(t)
            parts.append(m)
            u, t = simulate_flows(15, 400 + i, schema.EXTRACTOR_PYTHON, "-", "-", f"2018-0{1 + i}-10 09:30:00",
                                  ip_prefix=f"172.18.{i}.")
            parts.append(u)
        cap = pd.concat(parts, ignore_index=True)
        caps.append(cap)
        cap.to_csv(d / f"CTU-Capture-{i}.csv", index=False)
    caps[0].iloc[:150].to_csv(d / "telnet.csv", index=False)      # subconjunto exacto de CTU-Capture-0
    d = root / "CICUNSW-NB15"
    d.mkdir()
    parts = []
    for j, (lab, det, shift, n) in enumerate([("Benign", "Benign", 0.0, 1500), ("Malicious", "Exploits", 1.0, 150),
                                               ("Malicious", "Fuzzers", 1.6, 150), ("Malicious", "Generic", 2.0, 100),
                                               ("Malicious", "Reconnaissance", 2.4, 150), ("Malicious", "DoS", 3.0, 100),
                                               ("Malicious", "Backdoor", 3.4, 80)]):
        for s, t0 in enumerate(("2015-01-22 07:00:00", "2015-02-17 20:00:00")):
            df, t = simulate_flows(n // 2, 500 + 10 * j + s, schema.EXTRACTOR_JAVA, lab, det, t0, span_minutes=170,
                                   attack_shift=shift, repeat=0.2, ip_prefix=f"175.45.{j}.")
            truth.update(t)
            parts.append(df)
    to_long_names(pd.concat(parts, ignore_index=True)).to_csv(d / "CICFlowMeter_out.csv", index=False)
    return truth


@pytest.fixture(scope="session")
def mini(tmp_path_factory):
    """Árbol sintético + caché + únicos + censo + partición + muestra, construidos una vez."""
    from training_v4 import cache, census, sampling, splits, uniq
    base = tmp_path_factory.mktemp("v4")
    old_env = os.environ.get("IOT_V4_EXTRA_WRITE_ROOT")
    os.environ["IOT_V4_EXTRA_WRITE_ROOT"] = str(tmp_path_factory.getbasetemp())
    data = base / "data" / "Entrenamiento"
    truth = build_tree(data)
    old_sources = dict(sources.SOURCES)
    counts = {sources.CICIOT: len(CICIOT_FILES), sources.IOT23: 10, sources.UNSW: 1}
    for k, n in counts.items():
        sources.SOURCES[k] = dataclasses.replace(old_sources[k], expected_csv=n)
    cache_root, out_root = base / "cache_v4", base / "output_v4"
    quiet = lambda *_: None  # noqa: E731
    stats = cache.build_all(cache_root, data_root=data, threads=2, memory_limit="1GB", log=quiet)
    uniq.build_all(cache_root, threads=2, memory_limit="1GB", log=quiet)
    cen = census.run(cache_root, out_root, threads=2, memory_limit="1GB", log=quiet, docs=False)
    split = splits.run(cache_root, out_root, threads=2, memory_limit="1GB", log=quiet)
    cfg = json.loads((ROOT / "training_v4" / "config_v4.json").read_text())
    cfg.update({"run_id": "mini", "threads": 2})
    cfg["sampling"].update({"train_budget": 1200, "validation_budget": 600})
    cfg["lgb_l1"].update({"num_boost_round": 30, "early_stopping_rounds": 5, "min_data_in_leaf": 5, "num_leaves": 15})
    cfg["lgb_l2"].update({"num_boost_round": 20, "early_stopping_rounds": 5, "min_data_in_leaf": 5, "num_leaves": 15})
    cfg["rf"].update({"n_estimators": 10, "max_samples": 300, "max_rows_in_ram": 1000})
    cfg["iforest"].update({"n_estimators": 10, "max_samples": 64, "max_rows_in_ram": 500})
    cfg["bootstrap"]["n"] = 20
    cfg["probe"] = {"num_boost_round": 20, "max_rows": 5000}
    run_dir = cache_root / "runs" / "mini"
    rep = sampling.run(cfg, cache_root, out_root, run_dir, threads=2, memory_limit="1GB", log=quiet)
    yield {"base": base, "data": data, "cache": cache_root, "out": out_root, "truth": truth, "stats": stats,
           "census": cen, "split": split, "cfg": cfg, "run_dir": run_dir, "sampling": rep, "counts": counts}
    sources.SOURCES.clear()
    sources.SOURCES.update(old_sources)
    if old_env is None:
        os.environ.pop("IOT_V4_EXTRA_WRITE_ROOT", None)
    else:
        os.environ["IOT_V4_EXTRA_WRITE_ROOT"] = old_env

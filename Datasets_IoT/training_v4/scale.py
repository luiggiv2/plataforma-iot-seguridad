"""
Curva de escala de LightGBM en L1: tiempo, RSS pico y F1 en VALIDACIÓN por tamaño de train.

Cada tamaño corre en un subproceso propio (así el RSS pico es el de ese tamaño) y deja
`output_v4/scale/<run_id>/size_<n>.json`. Es reanudable: un tamaño ya medido se salta.

La validación es siempre la misma (la de la corrida base, `--run-id`). El test sellado no
se lee. El número de árboles de cada tamaño lo elige la CV por grupos dentro de su train
(`train.select_rounds_group_cv`), no la validación. Para poder llegar a tamaños grandes, el muestreo de la curva no limita el
desequilibrio dentro de cada fuente y reparte entre fuentes lo que una no puede llenar;
el equilibrio lo ponen los pesos `w_l1`.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import time
from pathlib import Path

from . import experiment, guard


def scale_dir(base_run: str) -> Path:
    return guard.OUTPUT_ROOT / "scale" / base_run


def size_config(cfg: dict, size: int) -> dict:
    c = copy.deepcopy(cfg)
    base = cfg["run_id"]
    c["run_id"] = f"{base}__scale_{size}"
    c["sampling"].update({"train_budget": size, "max_imbalance_ratio": None, "redistribute_across_datasets": True})
    c["lgb_l1"].update(cfg.get("scale_lgb_overrides", {"learning_rate": 0.1, "num_boost_round": 600,
                                                         "early_stopping_rounds": 30}))
    c["scale_base_run"] = base
    return c


def run_one(cfg: dict, size: int, args, log) -> dict:
    """Un tamaño: muestrea train, entrena L1 LightGBM, mide en la validación de la corrida base."""
    from . import sampling, train
    base = cfg["run_id"]
    c = size_config(cfg, size)
    cdir, odir = experiment.run_dirs(c)
    experiment.freeze_config(c, odir)
    base_val = guard.CACHE_ROOT / "runs" / base / "sample" / "validation.parquet"
    if not base_val.exists():
        raise experiment.RunError(f"Falta la validación de la corrida base: {base_val}")
    t0 = time.time()
    rep = sampling.run(c, guard.CACHE_ROOT, guard.OUTPUT_ROOT, cdir, threads=args.threads,
                       memory_limit=args.memory_limit, log=log, partitions=("train",))
    t_sample = time.time() - t0
    rss_after_sampling = guard.peak_rss_gib()
    link = cdir / "sample" / "validation.parquet"
    if not link.exists():
        guard.assert_writable(link).symlink_to(base_val)
    doc = train.run(c, cdir / "sample", odir, log=log, l1_only=True)
    part = rep["partitions"]["train"]
    cal, raw = doc["l1"]["lgb_calibrado_oof"], doc["l1"]["lgb_raw_umbral_0.5"]
    res = {
        "requested_size": size, "n_train_vectors": part["n_vectors"], "n_rows_represented": part["n_rows_represented"],
        "composition": part["composition"], "sampling_seconds": round(t_sample, 1),
        "rss_peak_sampling_gib": round(rss_after_sampling, 3),
        "lgb_dataset_seconds": doc["resources"]["l1_lgb"]["dataset_seconds"],
        "lgb_train_seconds": doc["resources"]["l1_lgb"]["train_seconds"],
        "best_iteration": doc["resources"]["l1_lgb"]["best_iteration"],
        "stopping": {k: v for k, v in doc["resources"]["l1_lgb"]["stopping"].items() if k not in ("curve", "folds")},
        "total_seconds": round(time.time() - t0, 1), "rss_peak_gib": round(guard.peak_rss_gib(), 3),
        "validation": {
            "domain_macro_f1_oof": cal["domain_macro"]["f1_macro"], "domain_macro_f1_ci95": cal["domain_macro"].get("ci95", {}).get("f1_macro"),
            "domain_macro_mcc_oof": cal["domain_macro"]["mcc"], "domain_macro_fpr_oof": cal["domain_macro"]["fpr"],
            "domain_macro_fnr_oof": cal["domain_macro"]["fnr"], "domain_macro_pr_auc": cal["domain_macro"]["pr_auc"],
            "domain_macro_f1_raw_0.5": raw["domain_macro"]["f1_macro"], "pooled_f1_oof": cal["pooled"]["f1_macro"],
            "by_dataset_f1_oof": {d: v["f1_macro"] for d, v in cal["by_dataset"].items()},
            "by_dataset_fpr_oof": {d: v["fpr"] for d, v in cal["by_dataset"].items()},
            "by_dataset_fnr_oof": {d: v["fnr"] for d, v in cal["by_dataset"].items()},
        },
        "lgb_params": c["lgb_l1"], "run_id": c["run_id"],
    }
    out = guard.safe_mkdir(scale_dir(base))
    guard.safe_write_text(out / f"size_{size}.json", json.dumps(res, indent=1, ensure_ascii=False, default=str))
    if not getattr(args, "keep_sample", False):
        tp = guard.assert_writable(cdir / "sample" / "train.parquet")
        if tp.exists():
            tp.unlink()
    return res


def run(cfg: dict, sizes: list[int], args, log) -> dict:
    base = cfg["run_id"]
    out = guard.safe_mkdir(scale_dir(base))
    results = []
    for size in sizes:
        f = out / f"size_{size}.json"
        if not f.exists() or args.force:
            log(f"curva de escala: tamaño {size:,}")
            cmd = [sys.executable, "-m", "training_v4.run_pipeline", "scale-one", "--run-id", base,
                   "--sizes", str(size), "--threads", str(args.threads), "--memory-limit", args.memory_limit,
                   "--rss-limit-gib", str(args.rss_limit_gib)]
            if args.config:
                cmd += ["--config", args.config]
            with open(guard.assert_writable(out / f"size_{size}.log"), "w") as lf:
                rc = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT).returncode
            if rc != 0:
                log(f"curva de escala: tamaño {size:,} falló (código {rc}); ver {out / f'size_{size}.log'}")
                results.append({"requested_size": size, "failed": True, "returncode": rc})
                continue
        results.append(json.loads(f.read_text()))
    doc = {"base_run": base, "generated": time.strftime("%Y-%m-%d %H:%M:%S"), "partition_eval": "validation",
           "results": results}
    guard.safe_write_text(out / "scale_curve.json", json.dumps(doc, indent=1, ensure_ascii=False, default=str))
    lines = ["| Tamaño pedido | Vectores de train | Filas representadas | Muestreo (s) | Dataset LGB (s) | Entrenamiento (s) | Total (s) | RSS pico (GiB) | Iteraciones | F1 domain-macro (val, oof) | F1 pooled (val) |",
             "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in results:
        if r.get("failed"):
            lines.append(f"| {r['requested_size']:,} | falló (código {r['returncode']}) | | | | | | | | | |")
            continue
        v = r["validation"]
        lines.append(f"| {r['requested_size']:,} | {r['n_train_vectors']:,} | {r['n_rows_represented']:,} | {r['sampling_seconds']} | "
                     f"{r['lgb_dataset_seconds']} | {r['lgb_train_seconds']} | {r['total_seconds']} | {r['rss_peak_gib']} | "
                     f"{r['best_iteration']} | {v['domain_macro_f1_oof']:.4f} | {v['pooled_f1_oof']:.4f} |")
    guard.safe_write_text(out / "scale_curve.md", "\n".join(lines) + "\n")
    log("\n" + "\n".join(lines))
    return doc

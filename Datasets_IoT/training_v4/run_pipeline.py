"""
CLI del pipeline v4, por etapas. Cada etapa deja sus resultados en disco y es reanudable.

  python -m training_v4.run_pipeline cache            # 123 CSV -> cache_v4/rows (Parquet)
  python -m training_v4.run_pipeline cache-v4b --cache-root cache_v4/v4b   # extractor v4 + etiquetas corregidas
  python -m training_v4.run_pipeline uniq  --cache-root cache_v4/v4b --contract cicflow_v4b
  python -m training_v4.run_pipeline split --cache-root cache_v4/v4b --split-id split_v4b_20261129 --iot23-targets 0.6,0.2,0.2
  python -m training_v4.run_pipeline uniq             # vectores únicos con conteo
  python -m training_v4.run_pipeline census           # censo JSON + docs/censo_datos.md
  python -m training_v4.run_pipeline split            # partición 70/15/15 por grupos + sello
  python -m training_v4.run_pipeline labels --config C.json   # únicos de IoT-23 con otra fuente de etiquetas + informe
  python -m training_v4.run_pipeline sample --run-id R --config C.json
  python -m training_v4.run_pipeline train  --run-id R
  python -m training_v4.run_pipeline probe  --run-id R
  python -m training_v4.run_pipeline scale  --run-id R --sizes 2e6,5e6,10e6

Ejecutar desde `Datasets_IoT/`. La raíz de datos se toma de `IOT_DATA_ROOT`.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from . import guard

guard.disable_bytecode()


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="training_v4.run_pipeline")
    ap.add_argument("stage", choices=["cache", "cache-v4b", "uniq", "census", "split", "labels", "sample", "train",
                                      "probe", "scale", "scale-one", "all-data"])
    ap.add_argument("--keep-sample", action="store_true")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--config", default=None, help="JSON con la configuración de la corrida")
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--memory-limit", default="4GB", help="límite de DuckDB")
    ap.add_argument("--rss-limit-gib", type=float, default=9.0)
    ap.add_argument("--sizes", default="2e6,5e6,10e6")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--cache-root", default=None, help="raíz de la caché (por defecto cache_v4; v4-b: cache_v4/v4b)")
    ap.add_argument("--split-id", default=None, help="partición (por defecto la de v4-a)")
    ap.add_argument("--contract", default=None, help="contrato para uniq (por defecto cicflow_legacy_v4a)")
    ap.add_argument("--split-seed", type=int, default=None, help="semilla de una partición nueva")
    ap.add_argument("--pin-split", default=None,
                    help="en `split`: copia la asignación de grupos de esta partición (sello nuevo)")
    ap.add_argument("--iot23-targets", default=None,
                    help="proporciones train,validation,test solo para IoT-23 en `split` (p. ej. 0.6,0.2,0.2)")
    a = ap.parse_args(argv)
    cache_root = guard.resolve_cache_root(a.cache_root)

    with guard.RssMonitor(limit_gib=a.rss_limit_gib) as mon:
        if a.stage in ("cache", "all-data"):
            from . import cache
            stats = cache.build_all(guard.CACHE_ROOT, threads=a.threads, memory_limit=a.memory_limit, log=_log)
            _log(f"cache: {len(stats)} archivos, {sum(s['n_rows'] for s in stats):,} filas")
        if a.stage == "cache-v4b":
            from . import cache_v3
            stats = cache_v3.build_all(cache_root, threads=a.threads, memory_limit=a.memory_limit,
                                       force=a.force, log=_log)
            _log(f"cache-v4b: {len(stats)} archivos, {sum(s['n_rows'] for s in stats):,} filas")
        if a.stage in ("uniq", "all-data"):
            from . import schema, uniq
            uniq.build_all(cache_root, contract_name=a.contract or schema.DEFAULT_CONTRACT,
                           threads=a.threads, memory_limit=a.memory_limit, log=_log)
        if a.stage in ("census", "all-data"):
            from . import census
            census.run(guard.CACHE_ROOT, guard.OUTPUT_ROOT, threads=min(a.threads, 4),
                       memory_limit=a.memory_limit, log=_log)
        if a.stage in ("split", "all-data"):
            from . import splits
            tbd = None
            if a.iot23_targets:
                tr, va, te = (float(x) for x in a.iot23_targets.split(","))
                tbd = {"IoT-23": {"train": tr, "validation": va, "test": te}}
            splits.run(cache_root, guard.OUTPUT_ROOT, threads=a.threads, memory_limit=a.memory_limit,
                       log=_log, force=a.force, split_id=a.split_id or splits.SPLIT_ID,
                       seed=a.split_seed or splits.SPLIT_SEED, targets_by_dataset=tbd, pin_from=a.pin_split)
        if a.stage == "labels":
            from . import experiment, labels
            labels.run(experiment.load_config(a.config, a.run_id), guard.CACHE_ROOT, threads=a.threads,
                       memory_limit=a.memory_limit, log=_log)
        if a.stage in ("sample", "train", "probe", "scale", "scale-one"):
            from . import experiment
            cfg = experiment.load_config(a.config, a.run_id)
            if a.stage == "sample":
                experiment.stage_sample(cfg, a, _log)
            elif a.stage == "train":
                experiment.stage_train(cfg, a, _log)
            elif a.stage == "probe":
                experiment.stage_probe(cfg, a, _log)
            elif a.stage == "scale":
                experiment.stage_scale(cfg, a, _log)
            elif a.stage == "scale-one":
                from . import scale
                scale.run_one(cfg, int(float(a.sizes)), a, _log)
        _log(f"recursos: {json.dumps(mon.snapshot())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""
Etapas de una corrida: muestreo, entrenamiento, sonda de procedencia y curva de escala.

Una corrida vive en dos sitios:
  cache_v4/runs/<run_id>/sample/   Parquet de la muestra (train, validation)
  output_v4/runs/<run_id>/         config.json, modelos, métricas, manifiesto

El `run_id` es inmutable: si ya existe con otra configuración, la etapa aborta.
Ninguna etapa lee el test sellado.
"""

from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path

from . import guard, schema, sources, splits

DEFAULT_CONFIG = Path(__file__).with_name("config_v4.json")


class RunError(RuntimeError):
    pass


def load_config(path: str | None, run_id: str | None) -> dict:
    cfg = json.loads(Path(path or DEFAULT_CONFIG).read_text())
    if run_id:
        cfg["run_id"] = run_id
    sources.enabled_sources(cfg["sources"])       # rechaza Edge-IIoTset / CIC-ToN-IoT
    schema.get_contract(cfg["contract"])
    cfg.setdefault("split_id", splits.SPLIT_ID)
    from . import labels
    labels.settings(cfg)                          # valida el bloque "labels" (fuente de etiquetas de IoT-23)
    return cfg


def config_hash(cfg: dict) -> str:
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def run_dirs(cfg: dict, create: bool = True) -> tuple[Path, Path]:
    cdir = guard.CACHE_ROOT / "runs" / cfg["run_id"]
    odir = guard.OUTPUT_ROOT / "runs" / cfg["run_id"]
    if create:
        guard.safe_mkdir(cdir)
        guard.safe_mkdir(odir)
    return cdir, odir


def freeze_config(cfg: dict, odir: Path) -> None:
    """Escribe config.json la primera vez; después exige que no haya cambiado."""
    p = guard.assert_writable(odir / "config.json")
    if p.exists():
        old = json.loads(p.read_text())
        if config_hash(old) != config_hash(cfg):
            raise RunError(f"El run_id {cfg['run_id']!r} ya existe con otra configuración. Use otro run_id.")
        return
    guard.safe_write_text(p, json.dumps(cfg, indent=1, ensure_ascii=False))


def stage_sample(cfg: dict, args, log) -> dict:
    from . import sampling
    cdir, odir = run_dirs(cfg)
    freeze_config(cfg, odir)
    rep = sampling.run(cfg, guard.resolve_cache_root(cfg.get("cache_root")), guard.OUTPUT_ROOT, cdir, threads=args.threads,
                       memory_limit=args.memory_limit, log=log)
    guard.safe_write_text(odir / "sampling_report.json", json.dumps(rep, indent=1, ensure_ascii=False, default=str))
    return rep


def stage_train(cfg: dict, args, log) -> dict:
    from . import train
    cdir, odir = run_dirs(cfg)
    freeze_config(cfg, odir)
    return train.run(cfg, cdir / "sample", odir, log=log)


def stage_probe(cfg: dict, args, log) -> dict:
    from . import probe
    cdir, odir = run_dirs(cfg)
    return probe.run(cfg, cdir / "sample", odir, log=log)


def stage_scale(cfg: dict, args, log) -> dict:
    from . import scale
    sizes = [int(float(x)) for x in args.sizes.split(",") if x]
    return scale.run(copy.deepcopy(cfg), sizes, args, log)

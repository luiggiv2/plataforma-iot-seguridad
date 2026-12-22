"""Manifiesto de artefactos de una corrida: SHA-256 y tamaño de cada archivo."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from . import PIPELINE_VERSION, guard

MANIFEST_NAME = "MANIFEST.json"


def sha256_file(path: Path, chunk: int = 1 << 22) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.hexdigest()


def write(run_dir: Path, extra: dict | None = None) -> dict:
    run_dir = Path(run_dir)
    files = {}
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != MANIFEST_NAME:
            files[str(p.relative_to(run_dir))] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    agg = hashlib.sha256(json.dumps({k: v["sha256"] for k, v in files.items()}, sort_keys=True).encode()).hexdigest()
    doc = {"pipeline_version": PIPELINE_VERSION, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
           "n_files": len(files), "aggregate_sha256": agg, **(extra or {}), "files": files}
    guard.safe_write_text(run_dir / MANIFEST_NAME, json.dumps(doc, indent=1, ensure_ascii=False))
    return doc


def verify(run_dir: Path) -> list[str]:
    """Devuelve la lista de archivos cuyo hash no coincide (vacía si todo está bien)."""
    run_dir = Path(run_dir)
    doc = json.loads((run_dir / MANIFEST_NAME).read_text())
    return [k for k, v in doc["files"].items()
            if not (run_dir / k).exists() or sha256_file(run_dir / k) != v["sha256"]]

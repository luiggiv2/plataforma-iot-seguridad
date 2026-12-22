"""
Guarda de escritura, rutas del proyecto y medición de memoria.

Regla dura: los datos originales son de SOLO LECTURA. Toda ruta de salida del pipeline pasa
por `assert_writable`, que aborta si la ruta (resuelta, sin enlaces simbólicos) cae
dentro de un árbol protegido o fuera de las raíces de escritura permitidas.
"""

from __future__ import annotations

import os
import resource
import sys
import threading
import time
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[2]            # raíz del repositorio
DATASETS_ROOT = PROJECT_ROOT / "Datasets_IoT"
TRAINING_ROOT = DATASETS_ROOT / "training_v4"
CACHE_ROOT = DATASETS_ROOT / "cache_v4"
OUTPUT_ROOT = DATASETS_ROOT / "output_v4"
DOCS_ROOT = PROJECT_ROOT / "docs"

DEFAULT_DATA_ROOT = str(DATASETS_ROOT / "data")

# Nombres de directorio que nunca pueden aparecer en una ruta de salida.
PROTECTED_DIR_NAMES = ("datos_originales",)

# Subárboles de datos que el entrenamiento no puede LEER (solo validación externa).
EXTERNAL_ONLY_DIR_NAMES = ("Validacion_externa", "Validacion GothAM", "Capturas_IoT_Real",
                           "Edge-IIoTset", "Edge-IIoTset-csv", "CIC-ToN-IoT")


class WriteGuardError(RuntimeError):
    """Intento de escribir en una ruta protegida o fuera de las raíces permitidas."""


class ExternalDataError(RuntimeError):
    """Intento de leer datos reservados a la validación externa desde el entrenamiento."""


def data_root() -> Path:
    """Raíz de datos: variable `IOT_DATA_ROOT` o el valor por defecto (solo lectura)."""
    return Path(os.environ.get("IOT_DATA_ROOT", DEFAULT_DATA_ROOT))


def training_data_root() -> Path:
    return data_root() / "Entrenamiento"


def allowed_write_roots() -> tuple[Path, ...]:
    extra = os.environ.get("IOT_V4_EXTRA_WRITE_ROOT")  # solo para pruebas (tmp_path)
    roots = [TRAINING_ROOT, CACHE_ROOT, OUTPUT_ROOT,
             DOCS_ROOT / "pipeline_v4.md", DOCS_ROOT / "censo_datos.md",
             DATASETS_ROOT / "requirements_v4.txt"]
    if extra:
        roots.append(Path(extra))
    return tuple(r.resolve() for r in roots)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def assert_writable(path: str | os.PathLike) -> Path:
    """Devuelve la ruta resuelta o lanza `WriteGuardError`. Llamar ANTES de escribir."""
    p = Path(path).expanduser()
    resolved = Path(os.path.realpath(p))
    for candidate in (p.absolute(), resolved):
        if any(part in PROTECTED_DIR_NAMES for part in candidate.parts):
            raise WriteGuardError(
                f"Ruta de salida dentro de un árbol protegido (solo lectura): {candidate}")
    protected_data = Path(os.path.realpath(DEFAULT_DATA_ROOT))
    if _is_within(resolved, protected_data):
        raise WriteGuardError(f"Ruta de salida dentro de la raíz de datos protegida: {resolved}")
    if not any(resolved == r or _is_within(resolved, r) for r in allowed_write_roots()):
        raise WriteGuardError(
            f"Ruta de salida fuera de las raíces permitidas del pipeline v4: {resolved}")
    return resolved


def safe_mkdir(path: str | os.PathLike) -> Path:
    p = assert_writable(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_write_text(path: str | os.PathLike, text: str) -> Path:
    p = assert_writable(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def assert_training_readable(path: str | os.PathLike) -> Path:
    """El entrenamiento solo lee de `Entrenamiento/` y de su propia caché."""
    p = Path(os.path.realpath(Path(path).expanduser()))
    if any(part in EXTERNAL_ONLY_DIR_NAMES for part in p.parts):
        raise ExternalDataError(
            f"Ruta reservada a validación externa; el entrenamiento no puede leerla: {p}")
    return p


def disable_bytecode() -> None:
    """Evita `__pycache__` fuera del proyecto (p. ej. al importar algo de solo lectura)."""
    sys.dont_write_bytecode = True


# ── Memoria ──────────────────────────────────────────────────────────────────

def resolve_cache_root(value: str | os.PathLike | None) -> Path:
    """Raíz de caché de una corrida: None -> cache_v4; relativa -> desde Datasets_IoT. Debe quedar dentro de cache_v4."""
    if value is None:
        return CACHE_ROOT
    p = Path(value)
    p = (p if p.is_absolute() else DATASETS_ROOT / p).resolve()
    if not _is_within(p, CACHE_ROOT.resolve()):
        raise WriteGuardError(f"La raíz de caché debe estar dentro de {CACHE_ROOT}: {p}")
    return p


def rss_gib() -> float:
    return psutil.Process().memory_info().rss / 2**30


def peak_rss_gib() -> float:
    """RSS pico del proceso (macOS: `ru_maxrss` en bytes; Linux: en kB)."""
    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return v / 2**30 if sys.platform == "darwin" else v / 2**20


class RssMonitor:
    """Muestrea el RSS en un hilo y aborta el proceso si supera `limit_gib`."""

    def __init__(self, limit_gib: float = 9.0, interval: float = 0.5, hard: bool = True):
        self.limit, self.interval, self.hard = limit_gib, interval, hard
        self.peak = 0.0
        self._stop = threading.Event()
        self._t: threading.Thread | None = None
        self.t0 = time.time()

    def _run(self) -> None:
        proc = psutil.Process()
        while not self._stop.is_set():
            rss = proc.memory_info().rss / 2**30
            self.peak = max(self.peak, rss)
            if self.hard and rss > self.limit:
                sys.stderr.write(f"\n[RssMonitor] RSS {rss:.2f} GiB > límite {self.limit} GiB. Abortando.\n")
                sys.stderr.flush()
                os._exit(97)
            self._stop.wait(self.interval)

    def __enter__(self) -> "RssMonitor":
        self.t0 = time.time()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._t:
            self._t.join(timeout=2)
        self.peak = max(self.peak, rss_gib())

    def snapshot(self) -> dict:
        return {"rss_peak_sampled_gib": round(max(self.peak, rss_gib()), 3),
                "rss_peak_rusage_gib": round(peak_rss_gib(), 3),
                "elapsed_s": round(time.time() - self.t0, 1)}

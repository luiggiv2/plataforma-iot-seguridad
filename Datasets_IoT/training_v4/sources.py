"""
Configuración de fuentes de entrenamiento.

Cada fuente declara su directorio, la semántica de su extractor (se comprueba con una
huella medida, ver `cache.fingerprint`), su estrategia de agrupación y si entra en el
entrenamiento. `enabled_sources` permite la ablación con CIC-UNSW-NB15 o sin él.

Edge-IIoTset y CIC-ToN-IoT NO son fuentes: son validación externa y este módulo se
niega a registrarlas.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import guard
from .schema import EXTRACTOR_JAVA, EXTRACTOR_PYTHON

CICIOT, IOT23, UNSW = "CICIoT2023", "IoT-23", "CIC-UNSW-NB15"
EXTERNAL_ONLY = ("Edge-IIoTset", "CIC-ToN-IoT")


@dataclass(frozen=True)
class Source:
    name: str
    directory: str               # relativo a <IOT_DATA_ROOT>/Entrenamiento
    extractor: str
    grouping: str                # "capture" | "file_window" | "session_window"
    window_minutes: int | None
    expected_csv: int
    session_gap_seconds: int = 300
    notes: str = ""


SOURCES: dict[str, Source] = {
    CICIOT: Source(CICIOT, "cciot2023_cicflow_labeled", EXTRACTOR_PYTHON, "file_window", 5, 88,
                   notes="El archivo es una exportación por familia de ataque, no una captura."),
    IOT23: Source(IOT23, "iot23_cicflow_labeled", EXTRACTOR_PYTHON, "capture", None, 34,
                  notes="El archivo es la captura CTU; no se subdivide."),
    UNSW: Source(UNSW, "CICUNSW-NB15", EXTRACTOR_JAVA, "session_window", 15, 1,
                 notes="CICFlowMeter Java: longitudes de payload, no de trama."),
}
EXPECTED_TOTAL_CSV = 123


class SourceError(RuntimeError):
    pass


def enabled_sources(names: list[str] | None = None) -> list[Source]:
    names = list(SOURCES) if names is None else list(names)
    for n in names:
        if n in EXTERNAL_ONLY:
            raise SourceError(f"{n} es solo validación externa; no puede ser fuente de entrenamiento.")
        if n not in SOURCES:
            raise SourceError(f"Fuente desconocida: {n!r}")
    return [SOURCES[n] for n in names]


def discover(root: Path | None = None, sources: list[Source] | None = None,
             strict: bool = True) -> list[dict]:
    """
    Lista TODOS los CSV de cada fuente (orden alfabético estable). Con `strict`, aborta
    si el número de archivos no coincide con el declarado: ningún archivo puede quedar
    fuera en silencio.
    """
    root = guard.assert_training_readable(root or guard.training_data_root())
    out = []
    for src in (sources or list(SOURCES.values())):
        d = root / src.directory
        files = sorted(p for p in d.glob("*.csv") if not p.name.startswith("."))
        if strict and len(files) != src.expected_csv:
            raise SourceError(f"{src.name}: se esperaban {src.expected_csv} CSV y hay {len(files)} en {d}")
        for p in files:
            out.append({"dataset": src.name, "path": str(p), "stem": p.stem,
                        "size_bytes": p.stat().st_size})
    return out

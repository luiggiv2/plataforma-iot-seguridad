"""Verificacion de integridad de los artefactos ML antes de deserializar.

Fase 8B.2, con el contrato estricto de la Fase 8B.2R.

`joblib.load` reconstruye objetos Python y **puede ejecutar codigo durante la
deserializacion**. Que la plataforma no este expuesta a Internet no mitiga ese
vector, porque el origen es el sistema de archivos local.

Se verifica **el conjunto completo** de artefactos antes de deserializar
**ninguno**, y se exige que el manifiesto describa **exactamente** los 10
artefactos que consume `PredictorV4` (modelos v4-c, corrida final_v4c_20261130):
ni uno menos, ni uno mas, sin duplicados. Hasta 2026-12 eran los 12 artefactos
de los modelos v2 (`TwoLevelPredictor`).

LIMITES DEL MECANISMO — declarados de forma explicita:

1. Detecta corrupcion o sustitucion respecto de una referencia confiable. **No es
   una firma digital.** No protege frente a un actor local capaz de modificar
   tambien este manifiesto y este codigo.
2. **TOCTOU residual**: el hash se calcula sobre una apertura y `joblib.load`
   realiza otra. Un actor con permiso de escritura podria sustituir el archivo
   entre ambas.

   Precision (Fase 8B.3): `joblib.load` **si acepta objetos de archivo**, de modo
   que cerrar la ventana reutilizando el mismo descriptor ya verificado es
   tecnicamente viable. **No se implemento ni se valido aqui**: antes de adoptarlo
   habria que evaluar compatibilidad con los artefactos existentes, el manejo de
   compresion y el uso de `mmap_mode`, que cambia el modo de lectura. Hasta
   entonces, el TOCTOU queda como **limitacion residual aceptada** para el entorno
   local, donde el actor necesitaria ya permiso de escritura sobre el directorio
   de modelos.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

MANIFEST_PATH = Path(__file__).resolve().parent / "artifacts_manifest.json"
MANIFEST_SCHEMA = "iot_ml_artifacts/v2"
_CHUNK = 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Conjunto EXACTO de artefactos que consume `PredictorV4`, con rutas relativas
#: a la carpeta de la corrida. El manifiesto debe coincidir con este conjunto:
#: cualquier omision, duplicado o adicion se rechaza.
REQUIRED_RELATIVE_PATHS: frozenset[str] = frozenset({
    "models/l1_rf.joblib",
    "models/l1_lgb.txt",
    "models/l1_iforest.joblib",
    "models/l2_family_lgb.txt",
    "models/calibrators.joblib",
    "models/preprocessor.json",
    "thresholds.json",
    "classes.json",
    "contract.json",
    "configuracion_operativa.json",
})
REQUIRED_COUNT = len(REQUIRED_RELATIVE_PATHS)  # 10


class ArtifactIntegrityError(RuntimeError):
    """El conjunto de artefactos no supero la verificacion. No se cargo ninguno."""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: Path | None = None) -> dict:
    p = manifest_path or MANIFEST_PATH
    if not p.is_file():
        raise ArtifactIntegrityError(f"Manifiesto de artefactos no encontrado: {p}")
    with p.open(encoding="utf-8") as fh:
        return json.load(fh)


def _resolve_inside(root: Path, relative: str) -> Path:
    """Resuelve `relative` dentro de `root`, rechazando cualquier escape."""
    rel = Path(relative)
    if rel.is_absolute():
        raise ArtifactIntegrityError(f"Ruta absoluta no admitida en el manifiesto: {relative}")
    if any(part == ".." for part in rel.parts):
        raise ArtifactIntegrityError(f"Ruta con traversal no admitida: {relative}")

    root_r = root.resolve(strict=True)
    target = (root_r / rel).resolve()

    if not target.is_relative_to(root_r):
        raise ArtifactIntegrityError(
            f"La ruta resuelta queda fuera del directorio autorizado: {relative}"
        )
    if not target.exists():
        raise ArtifactIntegrityError(f"Artefacto ausente: {relative}")
    if target.is_symlink() or not target.is_file():
        raise ArtifactIntegrityError(f"El artefacto no es un archivo regular: {relative}")
    return target


def _validate_manifest_contract(manifest: dict) -> list[dict]:
    """Valida la forma del manifiesto **antes** de tocar el sistema de archivos."""
    schema = manifest.get("manifest_schema")
    if schema != MANIFEST_SCHEMA:
        raise ArtifactIntegrityError(
            f"Esquema de manifiesto inesperado: {schema!r} (se esperaba {MANIFEST_SCHEMA!r})"
        )

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ArtifactIntegrityError("El manifiesto no declara ningun artefacto")

    declared = manifest.get("artifact_count")
    if declared != len(artifacts):
        raise ArtifactIntegrityError(
            f"artifact_count={declared} no coincide con el numero de entradas ({len(artifacts)})"
        )
    if len(artifacts) != REQUIRED_COUNT:
        raise ArtifactIntegrityError(
            f"El manifiesto declara {len(artifacts)} artefactos; se exigen exactamente {REQUIRED_COUNT}"
        )

    paths: list[str] = []
    semantic: list[tuple[str, str, str]] = []
    for art in artifacts:
        for campo in ("level", "kind", "name", "relative_path", "sha256"):
            if campo not in art:
                raise ArtifactIntegrityError(f"Entrada de manifiesto sin campo {campo!r}: {art}")
        sha = art["sha256"]
        if not isinstance(sha, str) or not _SHA256_RE.match(sha):
            raise ArtifactIntegrityError(
                f"SHA-256 ausente o malformado para {art['relative_path']}"
            )
        paths.append(art["relative_path"])
        semantic.append((art["level"], art["kind"], art["name"]))

    dup_paths = {p for p in paths if paths.count(p) > 1}
    if dup_paths:
        raise ArtifactIntegrityError(f"Rutas duplicadas en el manifiesto: {sorted(dup_paths)}")
    dup_sem = {s for s in semantic if semantic.count(s) > 1}
    if dup_sem:
        raise ArtifactIntegrityError(
            f"Claves level/kind/name duplicadas: {sorted('/'.join(s) for s in dup_sem)}"
        )

    declarados = set(paths)
    faltan = REQUIRED_RELATIVE_PATHS - declarados
    if faltan:
        raise ArtifactIntegrityError(f"Artefactos obligatorios ausentes: {sorted(faltan)}")
    sobran = declarados - REQUIRED_RELATIVE_PATHS
    if sobran:
        raise ArtifactIntegrityError(f"Artefactos no previstos en el manifiesto: {sorted(sobran)}")

    return artifacts


def verify_artifacts(
    models_root: Path,
    manifest_path: Path | None = None,
) -> dict[str, Path]:
    """Verifica los artefactos del manifiesto y devuelve sus rutas ya resueltas.

    La clave del diccionario devuelto es la **ruta relativa**, de modo que el
    cargador pueda usar directamente estas rutas verificadas y **no reconstruya
    otras** a partir de la raiz.

    Eleva `ArtifactIntegrityError` al primer fallo, **antes de que se deserialice
    nada**.
    """
    manifest = load_manifest(manifest_path)
    artifacts = _validate_manifest_contract(manifest)

    root = Path(models_root)
    if not root.is_dir():
        raise ArtifactIntegrityError(f"Directorio de modelos no encontrado: {root}")

    resolved: dict[str, Path] = {}
    for art in artifacts:
        rel = art["relative_path"]
        target = _resolve_inside(root, rel)
        actual = _sha256(target)
        if actual != art["sha256"]:
            raise ArtifactIntegrityError(
                f"SHA-256 no coincide para {rel}: esperado {art['sha256']}, obtenido {actual}"
            )
        resolved[rel] = target

    if set(resolved) != REQUIRED_RELATIVE_PATHS:
        raise ArtifactIntegrityError(
            "El conjunto verificado no coincide con el conjunto obligatorio"
        )

    logger.info("Integridad de artefactos verificada: %d/%d conformes", len(resolved), REQUIRED_COUNT)
    return resolved

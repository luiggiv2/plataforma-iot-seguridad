"""
Configuración de logging para la aplicación.

Fase 3C de la auditoría:
  - `RotatingFileHandler` en lugar de `FileHandler`: los archivos activos dejan
    de crecer sin límite.
  - Las rutas relativas se resuelven desde el directorio `backend/` del
    proyecto (vía `__file__`), nunca desde el cwd. Antes, arrancar el servidor
    desde otro directorio dispersaba los logs.
  - Nombre de archivo activo ESTABLE (`<logger>.log`), sin la fecha del día de
    arranque. Los archivos históricos `<logger>_YYYYMMDD.log` quedan intactos:
    no se abren, renombran, truncan ni eliminan.

Limitación conocida — `RotatingFileHandler` rota desde el propio proceso y no
coordina entre procesos. Es adecuado para la ejecución local de un solo proceso
que es el escenario de este proyecto. Con varios workers escribiendo el mismo
archivo, la rotación puede intercalarse de forma imprevista; resolverlo exigiría
un handler con bloqueo entre procesos o un colector externo, y ninguna de las
dos cosas entra en el alcance actual.
"""
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Optional

from app.config import settings

# backend/app/utils/logger.py → parents[2] == backend/
_BACKEND_ROOT = Path(__file__).resolve().parents[2]

#: Directorio de logs por defecto, relativo a `backend/`.
DEFAULT_LOG_DIR = "logs"

_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
_DATEFMT = "%Y-%m-%d %H:%M:%S"


def resolve_log_dir(log_dir: str = DEFAULT_LOG_DIR) -> Path:
    """
    Resuelve el directorio de logs.

    Una ruta absoluta se respeta tal cual (lo necesitan las pruebas con
    `tmp_path`). Una ruta relativa cuelga SIEMPRE de `backend/`, de modo que el
    destino no depende del directorio de trabajo actual.
    """
    path = Path(log_dir)
    return path if path.is_absolute() else _BACKEND_ROOT / path


def _has_console_handler(logger: logging.Logger) -> bool:
    # RotatingFileHandler hereda de FileHandler, que hereda de StreamHandler:
    # hay que excluir explícitamente los de archivo.
    return any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
        for h in logger.handlers
    )


def _file_handlers(logger: logging.Logger) -> list:
    return [h for h in logger.handlers if isinstance(h, logging.FileHandler)]


def setup_logger(
    name: str = "iot_security",
    level: int = logging.INFO,
    log_to_file: Optional[bool] = None,
    log_dir: str = DEFAULT_LOG_DIR,
    max_bytes: Optional[int] = None,
    backup_count: Optional[int] = None,
) -> logging.Logger:
    """
    Configura y retorna un logger de la aplicación.

    Es idempotente: llamarla varias veces con el mismo `name` no duplica
    handlers. Como mucho queda un handler de consola y un RotatingFileHandler.

    Args:
        name: Nombre del logger.
        level: Nivel de logging.
        log_to_file: Fuerza habilitar/deshabilitar el archivo. Si es None
            (por defecto) se respeta `settings.log_file_enabled`.
        log_dir: Directorio de logs. Relativo → `backend/<log_dir>`;
            absoluto → se usa tal cual.
        max_bytes: Tamaño máximo del archivo activo antes de rotar.
            Por defecto `settings.log_max_bytes`.
        backup_count: Número de copias de respaldo. Por defecto
            `settings.log_backup_count`.

    Returns:
        Logger configurado.
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)
    # Sin propagación: evita que el mismo registro se emita otra vez a través
    # de los handlers del logger raíz (uvicorn instala los suyos).
    logger.propagate = False

    # Los valores se leen en CADA llamada, no al importar el módulo, para que
    # las pruebas puedan alterarlos con monkeypatch.
    if log_to_file is None:
        log_to_file = getattr(settings, "log_file_enabled", True)
    if max_bytes is None:
        max_bytes = settings.log_max_bytes
    if backup_count is None:
        backup_count = settings.log_backup_count

    formatter = logging.Formatter(_FORMAT, datefmt=_DATEFMT)

    # ── Consola: como máximo uno ──────────────────────────────────
    if not _has_console_handler(logger):
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    # ── Archivo rotativo: como máximo uno ─────────────────────────
    existing_file_handlers = _file_handlers(logger)

    if log_to_file:
        if not existing_file_handlers:
            directory = resolve_log_dir(log_dir)
            directory.mkdir(parents=True, exist_ok=True)

            # Nombre estable, SIN fecha: no reabre los históricos fechados.
            file_path = directory / f"{name}.log"

            file_handler = logging.handlers.RotatingFileHandler(
                file_path,
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
                # delay=True: el archivo no se crea hasta el primer mensaje.
                delay=True,
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
    else:
        # Se retiran solo los handlers de ESTE logger; nunca se tocan los de otros.
        for handler in existing_file_handlers:
            logger.removeHandler(handler)
            handler.close()

    return logger


def get_logger(name: str = "iot_security") -> logging.Logger:
    """
    Obtiene un logger ya configurado, o lo configura si aún no lo está.

    Args:
        name: Nombre del logger.

    Returns:
        Logger.
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        return setup_logger(name)
    return logger

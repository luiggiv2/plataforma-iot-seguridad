"""
Pruebas de la configuración de logging (Fase 3C).

Todas las pruebas que escriben archivos lo hacen EXCLUSIVAMENTE dentro de
`tmp_path`. Ninguna toca backend/logs/. El fixture `unique_logger` retira y
cierra los handlers al terminar cada prueba para no dejar descriptores abiertos
ni contaminar el registro global de logging.
"""
import logging
import logging.handlers
import os
import uuid
from pathlib import Path

import pytest

from app.config import settings
from app.utils.logger import (
    DEFAULT_LOG_DIR,
    get_logger,
    resolve_log_dir,
    setup_logger,
)

# backend/tests/test_unit_logger.py → parents[1] == backend/
BACKEND_ROOT = Path(__file__).resolve().parents[1]
REAL_LOG_DIR = BACKEND_ROOT / "logs"


@pytest.fixture
def unique_logger():
    """Devuelve nombres de logger únicos y limpia sus handlers al terminar."""
    created = []

    def _make(prefix="test_logger"):
        name = f"{prefix}_{uuid.uuid4().hex[:12]}"
        created.append(name)
        return name

    yield _make

    for name in created:
        lg = logging.getLogger(name)
        for handler in list(lg.handlers):
            lg.removeHandler(handler)
            handler.close()


def _rotating(logger):
    """Único RotatingFileHandler del logger (falla si no hay exactamente uno)."""
    handlers = [
        h for h in logger.handlers
        if isinstance(h, logging.handlers.RotatingFileHandler)
    ]
    assert len(handlers) == 1, f"esperado 1 RotatingFileHandler, hay {len(handlers)}"
    return handlers[0]


class TestRotatingHandler:
    def test_creates_rotating_handler_not_plain_file_handler(self, unique_logger, tmp_path):
        logger = setup_logger(unique_logger(), log_to_file=True, log_dir=str(tmp_path))
        handler = _rotating(logger)
        assert isinstance(handler, logging.handlers.RotatingFileHandler)
        # No basta con isinstance: FileHandler simple quedaría descartado aquí
        assert type(handler) is logging.handlers.RotatingFileHandler
        assert not any(
            type(h) is logging.FileHandler for h in logger.handlers
        ), "no debe quedar ningún FileHandler simple"

    def test_defaults_come_from_settings(self, unique_logger, tmp_path):
        logger = setup_logger(unique_logger(), log_to_file=True, log_dir=str(tmp_path))
        handler = _rotating(logger)
        assert handler.maxBytes == settings.log_max_bytes
        assert handler.backupCount == settings.log_backup_count
        # Valores acordados para el entorno local
        assert settings.log_max_bytes == 10485760
        assert settings.log_backup_count == 5

    def test_explicit_params_override_defaults(self, unique_logger, tmp_path):
        logger = setup_logger(
            unique_logger(), log_to_file=True, log_dir=str(tmp_path),
            max_bytes=2048, backup_count=2,
        )
        handler = _rotating(logger)
        assert handler.maxBytes == 2048
        assert handler.backupCount == 2

    def test_encoding_is_utf8(self, unique_logger, tmp_path):
        logger = setup_logger(unique_logger(), log_to_file=True, log_dir=str(tmp_path))
        assert _rotating(logger).encoding == "utf-8"

    def test_delay_defers_file_creation(self, unique_logger, tmp_path):
        name = unique_logger()
        setup_logger(name, log_to_file=True, log_dir=str(tmp_path))
        assert not (tmp_path / f"{name}.log").exists(), "delay=True no debe crear el archivo"

    def test_active_filename_has_no_date_suffix(self, unique_logger, tmp_path):
        """El archivo activo usa nombre estable, no <logger>_YYYYMMDD.log."""
        name = unique_logger()
        logger = setup_logger(name, log_to_file=True, log_dir=str(tmp_path))
        logger.info("crear archivo")
        written = [p.name for p in tmp_path.iterdir()]
        assert written == [f"{name}.log"]


class TestRotation:
    def test_writing_enough_produces_backup(self, unique_logger, tmp_path):
        """Escribir por encima de maxBytes genera al menos un respaldo."""
        name = unique_logger()
        logger = setup_logger(
            name, log_to_file=True, log_dir=str(tmp_path),
            max_bytes=1024, backup_count=3,
        )
        payload = "x" * 200
        for i in range(60):
            logger.info("%03d %s", i, payload)

        assert (tmp_path / f"{name}.log").exists()
        backups = sorted(p.name for p in tmp_path.glob(f"{name}.log.*"))
        assert len(backups) >= 1, f"se esperaba al menos un respaldo, hay {backups}"
        assert f"{name}.log.1" in backups

    def test_never_exceeds_backup_count(self, unique_logger, tmp_path):
        name = unique_logger()
        logger = setup_logger(
            name, log_to_file=True, log_dir=str(tmp_path),
            max_bytes=512, backup_count=2,
        )
        for i in range(400):
            logger.info("%04d %s", i, "y" * 200)

        backups = list(tmp_path.glob(f"{name}.log.*"))
        assert len(backups) <= 2, f"backupCount=2 pero hay {len(backups)} respaldos"
        assert len(backups) == 2

    def test_active_file_size_stays_bounded(self, unique_logger, tmp_path):
        """El objetivo de la fase: el archivo activo deja de crecer sin límite."""
        name = unique_logger()
        max_bytes = 1024
        logger = setup_logger(
            name, log_to_file=True, log_dir=str(tmp_path),
            max_bytes=max_bytes, backup_count=2,
        )
        for i in range(500):
            logger.info("%04d %s", i, "z" * 200)

        active = tmp_path / f"{name}.log"
        # Se permite un registro en curso por encima del umbral: la rotación se
        # evalúa antes de escribir el siguiente.
        assert active.stat().st_size <= max_bytes * 2

    def test_all_output_confined_to_tmp_path(self, unique_logger, tmp_path):
        name = unique_logger()
        logger = setup_logger(
            name, log_to_file=True, log_dir=str(tmp_path),
            max_bytes=512, backup_count=2,
        )
        for i in range(200):
            logger.info("%04d %s", i, "w" * 200)

        for path in tmp_path.rglob("*"):
            assert tmp_path in path.resolve().parents or path.resolve() == tmp_path
        # Nada con este nombre fuera de tmp_path
        assert not list(REAL_LOG_DIR.glob(f"{name}*"))


class TestHistoricalFilesUntouched:
    def test_sentinel_dated_file_is_never_opened(self, unique_logger, tmp_path):
        """
        Un archivo histórico con el formato fechado debe conservar hash, tamaño
        y mtime aunque el logger del mismo nombre escriba.
        """
        import hashlib

        name = unique_logger("test_logger")
        sentinel = tmp_path / f"{name}_20260627.log"
        sentinel.write_text("historico intocable\n", encoding="utf-8")

        before_bytes = sentinel.read_bytes()
        before_hash = hashlib.sha256(before_bytes).hexdigest()
        before_size = sentinel.stat().st_size
        before_mtime = sentinel.stat().st_mtime_ns

        logger = setup_logger(
            name, log_to_file=True, log_dir=str(tmp_path),
            max_bytes=512, backup_count=2,
        )
        for i in range(100):
            logger.info("%03d %s", i, "q" * 200)

        assert sentinel.exists()
        assert hashlib.sha256(sentinel.read_bytes()).hexdigest() == before_hash
        assert sentinel.stat().st_size == before_size
        assert sentinel.stat().st_mtime_ns == before_mtime
        # El archivo activo es el de nombre estable, no el fechado
        assert (tmp_path / f"{name}.log").exists()


class TestHandlerHygiene:
    def test_repeated_setup_does_not_duplicate_handlers(self, unique_logger, tmp_path):
        name = unique_logger()
        first = setup_logger(name, log_to_file=True, log_dir=str(tmp_path))
        count_after_first = len(first.handlers)
        second = setup_logger(name, log_to_file=True, log_dir=str(tmp_path))

        assert first is second
        assert len(second.handlers) == count_after_first
        assert len([h for h in second.handlers
                    if isinstance(h, logging.handlers.RotatingFileHandler)]) == 1
        consoles = [h for h in second.handlers
                    if isinstance(h, logging.StreamHandler)
                    and not isinstance(h, logging.FileHandler)]
        assert len(consoles) == 1

    def test_many_setups_stay_bounded(self, unique_logger, tmp_path):
        name = unique_logger()
        for _ in range(5):
            logger = setup_logger(name, log_to_file=True, log_dir=str(tmp_path))
        assert len(logger.handlers) == 2  # 1 consola + 1 archivo

    def test_propagate_is_false(self, unique_logger, tmp_path):
        logger = setup_logger(unique_logger(), log_to_file=True, log_dir=str(tmp_path))
        assert logger.propagate is False

    def test_get_logger_configures_when_missing(self, unique_logger, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "log_file_enabled", False)
        name = unique_logger()
        logger = get_logger(name)
        assert logger.handlers
        assert logger.propagate is False

    def test_disabling_file_removes_only_own_handler(self, unique_logger, tmp_path):
        name_a = unique_logger()
        name_b = unique_logger()
        logger_a = setup_logger(name_a, log_to_file=True, log_dir=str(tmp_path))
        logger_b = setup_logger(name_b, log_to_file=True, log_dir=str(tmp_path))

        setup_logger(name_a, log_to_file=False, log_dir=str(tmp_path))

        assert not [h for h in logger_a.handlers
                    if isinstance(h, logging.FileHandler)]
        # El logger vecino conserva el suyo
        assert len([h for h in logger_b.handlers
                    if isinstance(h, logging.handlers.RotatingFileHandler)]) == 1


class TestFileToggle:
    def test_log_to_file_false_creates_no_file(self, unique_logger, tmp_path):
        name = unique_logger()
        logger = setup_logger(name, log_to_file=False, log_dir=str(tmp_path))
        logger.info("solo consola")

        assert not [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
        assert list(tmp_path.iterdir()) == []

    def test_settings_flag_disables_file_handler(self, unique_logger, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "log_file_enabled", False)
        name = unique_logger()
        logger = setup_logger(name, log_dir=str(tmp_path))  # sin log_to_file explícito
        logger.info("sin archivo")

        assert not [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
        assert list(tmp_path.iterdir()) == []

    def test_explicit_true_overrides_settings_flag(self, unique_logger, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "log_file_enabled", False)
        name = unique_logger()
        logger = setup_logger(name, log_to_file=True, log_dir=str(tmp_path))
        logger.info("con archivo pese al flag")

        assert (tmp_path / f"{name}.log").exists()

    def test_console_handler_always_present(self, unique_logger, tmp_path):
        logger = setup_logger(unique_logger(), log_to_file=False, log_dir=str(tmp_path))
        consoles = [h for h in logger.handlers
                    if isinstance(h, logging.StreamHandler)
                    and not isinstance(h, logging.FileHandler)]
        assert len(consoles) == 1


class TestPathResolution:
    def test_absolute_path_is_respected(self, tmp_path):
        assert resolve_log_dir(str(tmp_path)) == tmp_path

    def test_relative_path_anchors_to_backend(self):
        assert resolve_log_dir("logs") == BACKEND_ROOT / "logs"
        assert resolve_log_dir(DEFAULT_LOG_DIR) == BACKEND_ROOT / "logs"

    def test_relative_path_is_independent_of_cwd(self, tmp_path, monkeypatch):
        expected = BACKEND_ROOT / "logs"

        for cwd in (BACKEND_ROOT, BACKEND_ROOT.parent, tmp_path, Path("/tmp")):
            monkeypatch.chdir(cwd)
            assert resolve_log_dir("logs") == expected, f"falló con cwd={cwd}"

    def test_cwd_change_does_not_target_repo_root_or_tmp(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        resolved = resolve_log_dir("logs")
        assert resolved == BACKEND_ROOT / "logs"
        assert resolved != Path.cwd() / "logs"
        assert resolved != BACKEND_ROOT.parent / "logs"

    def test_handler_file_lands_under_backend_when_relative(self, unique_logger, monkeypatch):
        """No escribe: solo comprueba a dónde apuntaría el handler."""
        monkeypatch.chdir("/tmp")
        monkeypatch.setattr(settings, "log_file_enabled", False)
        name = unique_logger()
        setup_logger(name, log_to_file=False)
        # La resolución es la que importa; el handler está deshabilitado.
        assert resolve_log_dir(DEFAULT_LOG_DIR) == BACKEND_ROOT / "logs"


class TestSuiteIsolation:
    def test_conftest_disables_file_logging_for_suite(self):
        assert os.environ.get("LOG_FILE_ENABLED") == "false"
        assert settings.log_file_enabled is False

    def test_importing_traffic_module_writes_nothing(self):
        """
        traffic.py llama a setup_logger() al importarse. Con el aislamiento
        activo no debe quedar ningún handler de archivo apuntando a backend/logs/.
        """
        import app.api.traffic as traffic

        review_logger = traffic.review_logger
        file_handlers = [h for h in review_logger.handlers
                         if isinstance(h, logging.FileHandler)
                         and h.baseFilename != os.devnull]   # el que añade pytest 9
        assert file_handlers == [], (
            "el logger de revisiones no debe tener handler de archivo durante la suite"
        )

    def test_no_app_logger_points_at_real_log_dir(self):
        """Ningún logger vivo debe estar escribiendo en backend/logs/."""
        offenders = []
        for name in list(logging.Logger.manager.loggerDict):
            lg = logging.getLogger(name)
            for handler in getattr(lg, "handlers", []):
                base = getattr(handler, "baseFilename", None)
                if base and REAL_LOG_DIR in Path(base).resolve().parents:
                    offenders.append((name, base))
        assert offenders == [], f"handlers apuntando a backend/logs/: {offenders}"

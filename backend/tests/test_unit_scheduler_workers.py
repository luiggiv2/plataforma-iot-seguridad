"""Pruebas de la proteccion scheduler/workers (Fase 9B.0).

Autocontenidas: NO construyen la aplicacion FastAPI, NO conectan a PostgreSQL,
NO cargan modelos ML y NO arrancan el scheduler ni uvicorn. `uvicorn.run` se
sustituye siempre por un doble que registra la llamada.

`run_server.main()` acepta `scheduler_enabled_resolver` precisamente para que la
regla pueda ejercitarse con un valor explicito, sin depender de `.env` ni del
entorno de ejecucion. La lectura real de `settings.scheduler_enabled` se prueba
aparte, en `TestResolverPorDefecto`.
"""

import ast
import re
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import run_server  # noqa: E402


RUN_SERVER_PATH = BACKEND_ROOT / "run_server.py"
README_PATH = BACKEND_ROOT / "README.md"


class _UvicornSpy:
    """Doble de `uvicorn.run`: registra llamadas y nunca arranca un servidor."""

    def __init__(self):
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))

    @property
    def called(self):
        return bool(self.calls)


@pytest.fixture
def uvicorn_spy(monkeypatch):
    spy = _UvicornSpy()
    monkeypatch.setattr(run_server.uvicorn, "run", spy)
    return spy


# ── 1-5. Matriz de la regla ──────────────────────────────────────────────────

class TestMatrizDeValidacion:
    def test_scheduler_habilitado_un_worker_permitido(self):
        """1. scheduler ON + workers=1 -> permitido, efectivos 1."""
        assert run_server.validate_worker_configuration(
            requested_workers=1, reload=False, scheduler_enabled=True
        ) == 1

    def test_scheduler_habilitado_dos_workers_rechazado(self):
        """2. scheduler ON + workers=2 -> rechazado."""
        with pytest.raises(run_server.SchedulerWorkerConflict):
            run_server.validate_worker_configuration(
                requested_workers=2, reload=False, scheduler_enabled=True
            )

    def test_scheduler_habilitado_cuatro_workers_rechazado(self):
        """3. scheduler ON + workers=4 -> rechazado."""
        with pytest.raises(run_server.SchedulerWorkerConflict):
            run_server.validate_worker_configuration(
                requested_workers=4, reload=False, scheduler_enabled=True
            )

    def test_scheduler_deshabilitado_cuatro_workers_permitido(self):
        """4. scheduler OFF + workers=4 -> permitido, efectivos 4."""
        assert run_server.validate_worker_configuration(
            requested_workers=4, reload=False, scheduler_enabled=False
        ) == 4

    def test_reload_reduce_los_efectivos_a_uno(self):
        """5. reload + workers=4 solicitados + scheduler ON -> efectivos 1, permitido."""
        assert run_server.effective_workers(requested_workers=4, reload=True) == 1
        assert run_server.validate_worker_configuration(
            requested_workers=4, reload=True, scheduler_enabled=True
        ) == 1

    def test_sin_reload_los_efectivos_son_los_solicitados(self):
        assert run_server.effective_workers(requested_workers=4, reload=False) == 4


# ── 6-8. Comportamiento de main() ────────────────────────────────────────────

class TestArranque:
    def test_caso_rechazado_no_invoca_uvicorn(self, uvicorn_spy):
        """6. En un caso rechazado, uvicorn.run NO se invoca y el codigo de salida no es cero."""
        with pytest.raises(SystemExit) as exc:
            run_server.main(
                argv=["--workers", "4"],
                scheduler_enabled_resolver=lambda: True,
            )

        assert exc.value.code != 0
        assert exc.value.code == run_server.EXIT_CONFIG_INCOMPATIBLE
        assert uvicorn_spy.called is False

    def test_caso_permitido_recibe_los_workers_efectivos(self, uvicorn_spy):
        """7a. Sin reload y sin scheduler, uvicorn recibe exactamente los solicitados."""
        run_server.main(
            argv=["--workers", "4"],
            scheduler_enabled_resolver=lambda: False,
        )

        assert len(uvicorn_spy.calls) == 1
        _, kwargs = uvicorn_spy.calls[0]
        assert kwargs["workers"] == 4
        assert kwargs["reload"] is False

    def test_reload_pasa_un_worker_aunque_se_pidan_cuatro(self, uvicorn_spy):
        """7b. Con reload, uvicorn recibe 1 pese a solicitarse 4, incluso con scheduler ON."""
        run_server.main(
            argv=["--reload", "--workers", "4"],
            scheduler_enabled_resolver=lambda: True,
        )

        assert len(uvicorn_spy.calls) == 1
        _, kwargs = uvicorn_spy.calls[0]
        assert kwargs["workers"] == 1
        assert kwargs["reload"] is True

    def test_scheduler_habilitado_un_worker_arranca(self, uvicorn_spy):
        run_server.main(
            argv=["--workers", "1"],
            scheduler_enabled_resolver=lambda: True,
        )

        assert len(uvicorn_spy.calls) == 1
        assert uvicorn_spy.calls[0][1]["workers"] == 1

    def test_mensaje_explica_las_dos_salidas(self, uvicorn_spy, capsys):
        """8. El mensaje indica usar un worker o deshabilitar el scheduler."""
        with pytest.raises(SystemExit):
            run_server.main(
                argv=["--workers", "2"],
                scheduler_enabled_resolver=lambda: True,
            )

        mensaje = capsys.readouterr().err
        assert "--workers 1" in mensaje
        assert "SCHEDULER_ENABLED=false" in mensaje
        assert "scheduler" in mensaje.lower()
        # No debe venderse como coordinacion distribuida.
        assert "no es coordinaci" in mensaje.lower()


# ── 9. El runner consulta el ajuste correcto ─────────────────────────────────

class TestResolverPorDefecto:
    def test_run_server_no_consulta_settings_workers(self):
        """9. `settings.workers` es configuracion muerta: el runner no debe leerla.

        Se analiza el AST, no el texto: asi las menciones en comentarios y
        docstrings (que explican por que NO se usa) no falsean el resultado.
        """
        arbol = ast.parse(RUN_SERVER_PATH.read_text(encoding="utf-8"))
        accesos = [
            nodo
            for nodo in ast.walk(arbol)
            if isinstance(nodo, ast.Attribute)
            and nodo.attr == "workers"
            and isinstance(nodo.value, ast.Name)
            and nodo.value.id == "settings"
        ]
        assert accesos == [], "run_server.py accede a settings.workers"

    def test_uvicorn_recibe_el_valor_validado(self):
        """El argumento `workers` de uvicorn.run es el valor devuelto por la validacion.

        Impide que vuelva la expresion original `args.workers if not args.reload
        else 1`, que calculaba los efectivos sin comprobar el scheduler.
        """
        arbol = ast.parse(RUN_SERVER_PATH.read_text(encoding="utf-8"))
        llamadas = [
            nodo
            for nodo in ast.walk(arbol)
            if isinstance(nodo, ast.Call)
            and isinstance(nodo.func, ast.Attribute)
            and nodo.func.attr == "run"
            and isinstance(nodo.func.value, ast.Name)
            and nodo.func.value.id == "uvicorn"
        ]
        assert len(llamadas) == 1
        kw = {k.arg: k.value for k in llamadas[0].keywords}
        assert isinstance(kw["workers"], ast.Name)
        assert kw["workers"].id == "workers"

    def test_el_resolver_por_defecto_lee_scheduler_enabled(self, monkeypatch):
        """El resolver por defecto consulta la configuracion real del scheduler."""
        from app.config import settings

        monkeypatch.setattr(settings, "scheduler_enabled", True)
        assert run_server._scheduler_is_enabled() is True

        monkeypatch.setattr(settings, "scheduler_enabled", False)
        assert run_server._scheduler_is_enabled() is False


# ── 10-11. Coherencia documental ─────────────────────────────────────────────

class TestREADME:
    def test_no_recomienda_cuatro_workers(self):
        """10. Ningun ejemplo del README arranca con mas de un worker."""
        texto = README_PATH.read_text(encoding="utf-8")
        valores = [int(v) for v in re.findall(r"--workers\s+(\d+)", texto)]
        assert valores, "Se espera al menos un ejemplo explicito de --workers"
        assert all(v == 1 for v in valores), f"Ejemplos con >1 worker: {valores}"
        assert "--workers 4" not in texto

    def test_advierte_sobre_scheduler_y_workers(self):
        texto = README_PATH.read_text(encoding="utf-8")
        assert "SCHEDULER_ENABLED=false" in texto
        assert "run_server.py" in texto

    def test_no_presenta_la_plataforma_como_desplegada(self):
        """11. Sin encabezados ni recomendaciones de produccion."""
        texto = README_PATH.read_text(encoding="utf-8")
        assert "Modo producción" not in texto
        assert "recomendado para producción" not in texto
        assert "prototipo académico de ejecución local" in texto

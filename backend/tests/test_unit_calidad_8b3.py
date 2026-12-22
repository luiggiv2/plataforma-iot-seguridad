"""Pruebas de la Fase 8B.3 — liveness/readiness, metadatos, CORS y dependencias."""

import logging
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app

BACKEND = Path(__file__).resolve().parent.parent
API_DIR = BACKEND / "app" / "api"


@pytest.fixture
def client():
    # raise_server_exceptions=False para poder observar el contrato del 500.
    return TestClient(app, raise_server_exceptions=False)


def _romper_bd(monkeypatch):
    import app.database as database

    def boom():
        raise RuntimeError("conexion caida: pg://admin:S3CR3T@localhost/iot")

    monkeypatch.setattr(database, "SessionLocal", boom)


def _romper_ml(monkeypatch):
    from app.api import traffic as T
    from app.ml.artifact_integrity import ArtifactIntegrityError

    monkeypatch.setattr(
        T.TwoLevelPredictor, "get_instance",
        staticmethod(lambda: (_ for _ in ()).throw(
            ArtifactIntegrityError("/ruta/modelo.joblib esperado aaa obtenido bbb"))),
    )


# ══════════════ B · liveness y readiness — DETERMINISTAS (8B.3R) ══════════════
#
# Las pruebas originales de 8B.3 usaban el `SessionLocal` real y podian cargar los
# modelos reales, con aserciones condicionales del tipo
# `if database available and ml_models available`. Eso las hacia pasar **aunque
# los componentes criticos estuvieran indisponibles**. Quedan supersedidas por
# estas, que aislan todas las dependencias con dobles explicitos.

SECRETO_BD = "pg://admin:S3CR3T_BD@localhost:5432/iot"
SECRETO_ML = "/ruta/privada/modelo.joblib esperado aaa obtenido bbb"

#: Centinela: se incrementa si alguna prueba alcanzase la implementacion real.
REAL_TOCADO: dict[str, int] = {"session_local": 0, "get_instance": 0}


class _SesionFalsa:
    """Sesión doble: acepta `SELECT 1` y registra su cierre."""

    def __init__(self, registro: dict):
        self._registro = registro

    def execute(self, *_a, **_k):
        self._registro["execute"] = self._registro.get("execute", 0) + 1
        return None

    def close(self):
        self._registro["close"] = self._registro.get("close", 0) + 1


class _PredictorFalso:
    def __init__(self, loaded: bool = True):
        self._loaded = loaded


class _SchedulerFalso:
    def __init__(self, running: bool = True):
        self.running = running


@pytest.fixture(autouse=True)
def _blindar_dependencias_reales(monkeypatch):
    """Impide que estas pruebas toquen PostgreSQL o los modelos reales."""
    import app.database as database
    from app.api import traffic as T

    def _session_real_prohibida():
        REAL_TOCADO["session_local"] += 1
        raise AssertionError("se invocó el SessionLocal REAL en una prueba de 8B.3")

    def _instance_real_prohibida():
        REAL_TOCADO["get_instance"] += 1
        raise AssertionError("se invocó el TwoLevelPredictor REAL en una prueba de 8B.3")

    monkeypatch.setattr(database, "SessionLocal", _session_real_prohibida)
    monkeypatch.setattr(T.TwoLevelPredictor, "get_instance", staticmethod(_instance_real_prohibida))
    yield


def _bd_ok(monkeypatch) -> dict:
    import app.database as database
    registro: dict = {}
    monkeypatch.setattr(database, "SessionLocal", lambda: _SesionFalsa(registro))
    return registro


def _bd_falla(monkeypatch):
    import app.database as database

    def boom():
        raise RuntimeError(f"conexion caida: {SECRETO_BD} SELECT 1 FROM alerts")

    monkeypatch.setattr(database, "SessionLocal", boom)


def _ml_ok(monkeypatch):
    from app.api import traffic as T
    monkeypatch.setattr(T.TwoLevelPredictor, "get_instance",
                        staticmethod(lambda: _PredictorFalso(loaded=True)))


def _ml_no_cargado(monkeypatch):
    from app.api import traffic as T
    monkeypatch.setattr(T.TwoLevelPredictor, "get_instance",
                        staticmethod(lambda: _PredictorFalso(loaded=False)))


def _ml_falla(monkeypatch):
    from app.api import traffic as T
    from app.ml.artifact_integrity import ArtifactIntegrityError
    monkeypatch.setattr(
        T.TwoLevelPredictor, "get_instance",
        staticmethod(lambda: (_ for _ in ()).throw(ArtifactIntegrityError(SECRETO_ML))),
    )


def _dqn(monkeypatch, presente: bool):
    """Recomendador de acciones (regla umbral desde 2026-12; antes, el DQN v1)."""
    monkeypatch.setattr(app.state, "recommender", object() if presente else None, raising=False)


def _scheduler(monkeypatch, *, habilitado: bool, corriendo: bool = True):
    monkeypatch.setattr(settings, "scheduler_enabled", habilitado, raising=False)
    monkeypatch.setattr(
        app.state, "scheduler",
        _SchedulerFalso(corriendo) if (habilitado and corriendo) else None,
        raising=False,
    )


def _todo_ok(monkeypatch):
    reg = _bd_ok(monkeypatch)
    _ml_ok(monkeypatch)
    _dqn(monkeypatch, True)
    _scheduler(monkeypatch, habilitado=True, corriendo=True)
    return reg


# ── liveness ──

def test_liveness_200_con_todas_las_dependencias_rotas(client, monkeypatch):
    _bd_falla(monkeypatch)
    _ml_falla(monkeypatch)
    _dqn(monkeypatch, False)
    _scheduler(monkeypatch, habilitado=True, corriendo=False)

    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "alive"
    assert "components" not in r.json()
    for f in ("S3CR3T_BD", "pg://", "/ruta/privada", "Traceback"):
        assert f not in r.text


# ── readiness · matriz determinista, sin condicionales ──

def test_readiness_todo_disponible_ready_200(client, monkeypatch):
    reg = _todo_ok(monkeypatch)
    r = client.get("/api/ready")
    assert r.status_code == 200
    b = r.json()
    assert b["status"] == "ready"
    assert b["components"] == {
        "database": "available", "ml_models": "available",
        "recommender": "available", "scheduler": "available",
    }
    assert "error_references" not in b
    assert reg.get("close", 0) >= 1, "la sesión doble no se cerró"


def test_readiness_bd_caida_503(client, monkeypatch):
    _bd_falla(monkeypatch); _ml_ok(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=False)

    r = client.get("/api/ready")
    assert r.status_code == 503
    assert r.json()["status"] == "unavailable"
    assert r.json()["components"]["database"] == "unavailable"


def test_readiness_ml_caido_503(client, monkeypatch):
    _bd_ok(monkeypatch); _ml_falla(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=False)

    r = client.get("/api/ready")
    assert r.status_code == 503
    assert r.json()["components"]["ml_models"] == "unavailable"


def test_readiness_ml_no_cargado_sin_excepcion_503_sin_referencia(client, monkeypatch):
    """`_loaded=False` sin excepción: unavailable, pero **sin inventar referencia**."""
    _bd_ok(monkeypatch); _ml_no_cargado(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=False)

    r = client.get("/api/ready")
    assert r.status_code == 503
    b = r.json()
    assert b["components"]["ml_models"] == "unavailable"
    assert "ml_models" not in b.get("error_references", {})


def test_readiness_recomendador_ausente_degraded_200(client, monkeypatch):
    _bd_ok(monkeypatch); _ml_ok(monkeypatch)
    _dqn(monkeypatch, False); _scheduler(monkeypatch, habilitado=False)

    r = client.get("/api/ready")
    assert r.status_code == 200, "el recomendador ausente nunca debe producir 503"
    assert r.json()["status"] == "degraded"
    assert r.json()["components"]["recommender"] == "unavailable"


def test_readiness_scheduler_deshabilitado_ready_200(client, monkeypatch):
    _bd_ok(monkeypatch); _ml_ok(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=False)

    r = client.get("/api/ready")
    assert r.status_code == 200
    assert r.json()["status"] == "ready", "el scheduler deshabilitado no debe degradar"
    assert r.json()["components"]["scheduler"] == "disabled"


def test_readiness_scheduler_habilitado_y_caido_degraded_200(client, monkeypatch):
    _bd_ok(monkeypatch); _ml_ok(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=True, corriendo=False)

    r = client.get("/api/ready")
    assert r.status_code == 200
    assert r.json()["status"] == "degraded"
    assert r.json()["components"]["scheduler"] == "unavailable"


def test_readiness_no_filtra_detalles(client, monkeypatch):
    _bd_falla(monkeypatch); _ml_falla(monkeypatch)
    _dqn(monkeypatch, False); _scheduler(monkeypatch, habilitado=False)

    cuerpo = client.get("/api/ready").json()
    # Las referencias son UUID aleatorios en hexadecimal: pueden contener
    # "aaa"/"bbb" por azar y no pueden transportar el secreto (solo son UUID).
    # Su formato y su correlacion con el log se verifican en la prueba siguiente.
    cuerpo.pop("error_references", None)
    texto = str(cuerpo)
    for f in ("S3CR3T_BD", "pg://", "/ruta/privada", "aaa", "bbb", "SELECT", "Traceback"):
        assert f not in texto, f"readiness filtra {f!r}"


# ── B · UUID correlacionable ──

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def test_referencias_uuid_correlacionan_respuesta_y_log(client, monkeypatch, caplog):
    _bd_falla(monkeypatch); _ml_falla(monkeypatch)
    _dqn(monkeypatch, True); _scheduler(monkeypatch, habilitado=False)

    with caplog.at_level(logging.ERROR, logger="app.utils.error_handling"):
        r = client.get("/api/ready")

    refs = r.json()["error_references"]
    assert set(refs) == {"database", "ml_models"}
    for componente, uid in refs.items():
        assert _UUID.match(uid), f"{componente}: UUID inválido"
        linea = next((l for l in caplog.text.splitlines() if uid in l), None)
        assert linea, f"{uid} no aparece en el log"
        esperado = "base de datos" if componente == "database" else "modelos ML"
        assert esperado in linea, f"{uid} no está asociado a {componente}"

    assert refs["database"] != refs["ml_models"]
    assert "S3CR3T_BD" in caplog.text and "/ruta/privada" in caplog.text


def test_sin_fallos_no_hay_referencias(client, monkeypatch):
    _todo_ok(monkeypatch)
    assert "error_references" not in client.get("/api/ready").json()


def test_api_health_es_alias_de_ready(client, monkeypatch):
    _todo_ok(monkeypatch)
    a, b = client.get("/api/health"), client.get("/api/ready")
    assert a.status_code == b.status_code
    assert a.json()["status"] == b.json()["status"]
    assert a.json()["components"] == b.json()["components"]
    assert a.json()["deprecated"] is True
    assert a.json()["use_instead"] == "/api/ready"


# ── C · deprecación real en OpenAPI ──

def test_openapi_marca_api_health_como_deprecado(client):
    spec = client.get("/openapi.json").json()
    assert spec["paths"]["/api/health"]["get"]["deprecated"] is True
    assert spec["paths"]["/api/ready"]["get"].get("deprecated") is not True


# ── centinela de aislamiento ──

def test_ninguna_prueba_toco_las_dependencias_reales():
    assert REAL_TOCADO == {"session_local": 0, "get_instance": 0}, (
        f"se alcanzó la implementación real: {REAL_TOCADO}"
    )


def test_traffic_health_no_usa_depends_get_predictor():
    src = (API_DIR / "traffic.py").read_text(encoding="utf-8")
    i = src.index("def ml_health_check")
    bloque = src[i: src.index("\n@router", i)]
    codigo = "\n".join(l for l in bloque.splitlines() if not l.strip().startswith("#"))
    assert "Depends(get_predictor)" not in codigo


# ── C · metadatos ──

def test_api_info_json_exacto(client):
    f = client.get("/api/info").json()["features"]
    assert f["recommendations_generated_automatically"] is True
    assert f["recommendations_informational_only"] is True
    assert f["automated_countermeasures"] is False
    assert f["recommender_controls_alerts"] is False
    assert "automated_recommendations" not in f


def test_ningun_nivel_declara_auto_action_true():
    for nivel, cfg in settings.threat_levels.items():
        assert cfg.get("auto_action") is False, f"{nivel} declara auto_action distinto de False"


def test_automated_recommendations_no_aparece_en_el_codigo():
    src = (BACKEND / "app" / "main.py").read_text(encoding="utf-8")
    assert '"automated_recommendations"' not in src


# ── D · CORS ──

def test_cors_origen_permitido_recibe_cabecera(client):
    origen = settings.cors_origins[0] if settings.cors_origins else "http://localhost:8080"
    r = client.get("/health", headers={"Origin": origen})
    assert r.headers.get("access-control-allow-origin") == origen


def test_cors_origen_no_permitido_no_recibe_cabecera(client):
    r = client.get("/health", headers={"Origin": "http://evil.example"})
    assert r.headers.get("access-control-allow-origin") is None


def test_cors_sin_allow_credentials(client):
    origen = settings.cors_origins[0] if settings.cors_origins else "http://localhost:8080"
    r = client.get("/health", headers={"Origin": origen})
    assert r.headers.get("access-control-allow-credentials") != "true"


def test_cors_sin_comodin():
    src = (BACKEND / "app" / "main.py").read_text(encoding="utf-8")
    assert 'allow_origins=["*"]' not in src
    assert "allow_credentials=False" in src


# ── E · dependencias ──

def _parse(path: Path) -> dict[str, tuple[str, str]]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]+\])?\s*([=><~!]+)\s*([^\s;#]+)", line)
        if m:
            out[m.group(1).lower().replace("_", "-")] = (m.group(3), m.group(4))
    return out


def test_dependencias_directas_pineadas_y_coinciden_con_el_lock():
    req = _parse(BACKEND / "requirements.txt")
    lock = _parse(BACKEND / "requirements.lock.txt")
    sin_pin = [n for n, (op, _) in req.items() if op != "=="]
    assert not sin_pin, f"dependencias sin pin exacto: {sin_pin}"
    ausentes = [n for n in req if n not in lock]
    assert not ausentes, f"declaradas pero ausentes del lock: {ausentes}"
    discrepan = [(n, req[n][1], lock[n][1]) for n in req if req[n][1] != lock[n][1]]
    assert not discrepan, f"versiones que no coinciden con el lock: {discrepan}"


def test_jose_y_passlib_retirados_de_ambos_ficheros():
    for f in ("requirements.txt", "requirements.lock.txt"):
        txt = (BACKEND / f).read_text(encoding="utf-8").lower()
        assert "python-jose" not in txt, f"python-jose sigue en {f}"
        assert re.search(r"^passlib", txt, re.M) is None, f"passlib sigue en {f}"


def test_dependencias_sin_uso_no_vuelven():
    """Ninguna se importa en el backend y varias acumulaban avisos de seguridad."""
    for f in ("requirements.txt", "requirements.lock.txt"):
        nombres = _parse(BACKEND / f)
        for p in ("aiohttp", "python-multipart", "asyncpg", "loguru", "ecdsa", "rsa", "pyasn1"):
            assert p not in nombres, f"{p} vuelve a estar en {f}"


def test_sklearn_sigue_pineado_en_1_7_2():
    req = (BACKEND / "requirements.txt").read_text(encoding="utf-8")
    assert "scikit-learn==1.7.2" in req


# ── F · manejador global ──

def test_handler_global_usa_el_contrato_publico():
    src = (BACKEND / "app" / "main.py").read_text(encoding="utf-8")
    bloque = src[src.index("async def global_exception_handler"):][:900]
    assert "public_detail" in bloque and "log_internal_error" in bloque
    assert "str(exc)" not in bloque
    assert '"detail"' in bloque


def test_handler_global_no_intercepta_httpexception(client):
    r = client.get("/api/dashboard/overview/no-existe")
    assert r.status_code == 404
    assert "Referencia:" not in r.text


def test_handler_global_conductual(caplog):
    """Ejecuta el manejador de verdad, sobre una app temporal.

    No se añade ninguna ruta de prueba a la aplicación productiva: se construye
    una app efímera que registra el **mismo** manejador.
    """
    from fastapi import FastAPI
    from app.main import global_exception_handler

    veneno = "SECRETO_FICTICIO /ruta/privada SELECT * FROM secrets"

    temp = FastAPI()
    temp.add_exception_handler(Exception, global_exception_handler)

    @temp.get("/boom")
    def _boom():
        raise RuntimeError(veneno)

    with TestClient(temp, raise_server_exceptions=False) as c:
        with caplog.at_level(logging.ERROR, logger="app.utils.error_handling"):
            r = c.get("/boom")

    assert r.status_code == 500
    cuerpo = r.json()
    assert set(cuerpo) == {"detail"}, f"el cuerpo publica campos de más: {set(cuerpo)}"

    m = re.search(r"^Error interno\. Referencia: ([0-9a-f-]{36})$", cuerpo["detail"])
    assert m, f"contrato público inesperado: {cuerpo['detail']!r}"
    uid = m.group(1)

    for fragmento in ("SECRETO_FICTICIO", "/ruta/privada", "SELECT", "Traceback", "RuntimeError"):
        assert fragmento not in r.text, f"la respuesta filtra {fragmento!r}"

    assert uid in caplog.text, "el UUID de la respuesta no aparece en el log"
    assert "SECRETO_FICTICIO" in caplog.text and "/ruta/privada" in caplog.text
    assert any(rec.exc_info for rec in caplog.records), "falta el traceback en el log"

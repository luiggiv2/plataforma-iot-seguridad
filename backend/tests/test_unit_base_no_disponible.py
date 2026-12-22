"""Avisos claros cuando no se puede abrir la base de datos."""
import pytest
import sqlalchemy
from fastapi.testclient import TestClient

import app.database as database
import run_server
from app.database import get_db
from app.main import app


class _Motor:
    url = sqlalchemy.make_url("postgresql://iot_user:secreto@localhost/iot_security_v2")

    def __init__(self, detalle):
        self.detalle = detalle

    def connect(self):
        raise sqlalchemy.exc.OperationalError("", {}, Exception(self.detalle))


@pytest.mark.parametrize("detalle, esperado", [
    ('FATAL:  database "iot_security_v2" does not exist', "createdb -O iot_user iot_security_v2"),
    ("connection refused", "PostgreSQL esté en marcha"),
])
def test_el_servidor_no_arranca_y_explica_por_que(monkeypatch, capsys, detalle, esperado):
    monkeypatch.setattr(database, "engine", _Motor(detalle))
    monkeypatch.setattr(run_server.uvicorn, "run", lambda *a, **k: pytest.fail("no debía arrancar"))
    with pytest.raises(SystemExit) as fin:
        run_server.main([], scheduler_enabled_resolver=lambda: False)
    assert fin.value.code == run_server.EXIT_SIN_BASE
    aviso = capsys.readouterr().err
    assert esperado in aviso and "secreto" not in aviso


@pytest.mark.acceso_real
def test_si_la_base_cae_la_api_lo_dice():
    def rota():
        raise sqlalchemy.exc.OperationalError("", {}, Exception("caída"))
        yield
    app.dependency_overrides[get_db] = rota
    try:
        r = TestClient(app).get("/api/auth/status")
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 503 and "base de datos" in r.json()["detail"]

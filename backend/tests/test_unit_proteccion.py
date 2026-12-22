"""Límites, cabeceras de seguridad e historial de cambios."""
import inspect
import re
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.api import alerts, auth as api_auth, devices, notifications, recommendations, traffic, vulnerabilities
from app.database import get_db
from app.main import app
from app.models.device import Device
from app.models.security_event import SecurityEvent
from app.services import auth_service as auth
from app.utils import proteccion

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
CLAVE, VISOR = "una frase para casa", "frase para mirar"


# ── Límites ──

@pytest.fixture
def mini():
    def crear(por_minuto=0, acceso=lambda scope: None):
        a = FastAPI()

        @a.post("/api/x")
        @a.post("/api/traffic/analyze-batch")
        async def eco(request: Request):
            return {"n": len(await request.body())}

        @a.get("/api/x")
        def ver():
            return {}

        a.add_middleware(proteccion.Proteccion, por_minuto=por_minuto, acceso=acceso)
        return a
    return crear


def test_limite_de_peticiones_por_equipo(mini):
    a = mini(5)
    panel = TestClient(a, client=("10.0.0.1", 1))
    assert [panel.get("/api/x").status_code for _ in range(6)] == [200] * 5 + [429]
    r = panel.get("/api/x")
    assert int(r.headers["retry-after"]) >= 1 and "Demasiadas" in r.json()["detail"]
    # Otro equipo y el programa de captura tienen su propio cupo
    assert TestClient(a, client=("10.0.0.2", 1)).get("/api/x").status_code == 200
    assert panel.get("/api/x", headers={"X-API-Key": "k"}).status_code == 200


def test_el_cupo_se_recupera(monkeypatch):
    reloj = [100.0]
    monkeypatch.setattr(proteccion.time, "monotonic", lambda: reloj[0])
    c = proteccion.Cupo(60)
    assert [c.espera("a") for _ in range(61)] == [0] * 60 + [1]
    reloj[0] += 2
    assert [c.espera("a") for _ in range(3)] == [0, 0, 1]


def test_limite_de_tamano(mini):
    c = TestClient(mini())
    mega = b"x" * proteccion.MB
    assert c.post("/api/x", content=mega).json() == {"n": proteccion.MB}
    assert c.post("/api/x", content=mega + b"x").status_code == 413
    assert c.post("/api/traffic/analyze-batch", content=mega * 2).status_code == 200
    assert c.post("/api/traffic/analyze-batch", headers={"content-length": str(33 * proteccion.MB)}).status_code == 413


def _sin_leer(ruta, cabeceras, aplicacion=app):
    """Envía solo las cabeceras: falla si la plataforma intenta leer el cuerpo."""
    import asyncio
    salida = []

    async def receive():
        raise AssertionError("leyó el cuerpo antes de comprobar el acceso")

    async def send(m):
        salida.append(m)

    cab = {"host": "127.0.0.1", "content-type": "application/json", **cabeceras}
    asyncio.run(aplicacion({
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
        "path": ruta, "raw_path": ruta.encode(), "query_string": b"", "root_path": "",
        "headers": [(k.encode(), v.encode()) for k, v in cab.items()],
        "client": ("10.0.0.9", 1), "server": ("127.0.0.1", 8000)}, receive, send))
    return salida[0]["status"], dict(salida[0]["headers"])


@pytest.mark.acceso_real
@pytest.mark.parametrize("ruta", ["/api/traffic/analyze-batch", "/api/devices/", "/api/auth/login"])
@pytest.mark.parametrize("extra", [{}, {"x-api-key": "iot_inventada"}, {"cookie": "iot_sesion=falsa"}])
def test_sin_acceso_no_se_lee_una_peticion_grande(nuevo, ruta, extra):
    nuevo()
    codigo, cab = _sin_leer(ruta, {"content-length": str(proteccion.CUERPO_SIN_ACCESO + 1), **extra})
    assert codigo == 401 and cab[b"connection"] == b"close"


@pytest.mark.acceso_real
def test_con_acceso_un_lote_grande_llega_a_su_ruta(nuevo, db):
    c = nuevo()
    grande = b'{"flows": [' + b" " * proteccion.MB * 2 + b"]}"
    json_ = {"content-type": "application/json"}
    clave = auth.crear_clave_sensor(db)
    # La ruta lo ha leído y lo rechaza por estar vacío, no por el acceso
    assert c.post("/api/traffic/analyze-batch", content=grande, headers={**json_, "X-API-Key": clave}).status_code == 400
    # La clave de captura no abre otras rutas, y se sabe antes de leer
    codigo, _ = _sin_leer("/api/alerts/", {"content-length": "100000", "x-api-key": clave})
    assert codigo == 403


def test_env_solo_para_su_dueno(tmp_path):
    from app.config import proteger_env
    f = tmp_path / ".env"
    assert proteger_env(f) is False      # no existe
    f.write_text("CLAVE=x")
    f.chmod(0o644)
    assert proteger_env(f) is True and f.stat().st_mode & 0o777 == 0o600
    assert proteger_env(f) is False


def test_cuerpo_sin_tamano_declarado(mini):
    assert TestClient(mini()).post("/api/x", content=iter([b"a", b"b"])).status_code == 411


def test_un_lote_maximo_cabe():
    import json
    import pandas as pd
    df = pd.read_parquet(Path(__file__).parent / "fixtures" / "equivalencia_v4c.parquet")
    df = df[[c for c in df.columns if c != "origen" and not c.startswith("ref_")]]
    mayor = max(len(json.dumps(f)) for f in df.to_dict("records"))
    assert mayor * 10_000 < proteccion.CUERPO_MAX_LOTE


# ── Cabeceras y panel ──

@pytest.mark.parametrize("ruta", ["/login.html", "/js/config.js", "/api/auth/status", "/api/devices/", "/no-existe"])
def test_cabeceras_en_todas_las_respuestas(nuevo, ruta):
    r = nuevo().get(ruta)
    assert "script-src 'self';" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert (r.headers.get("cache-control") == "no-store") == ruta.startswith("/api/")


def test_el_panel_no_depende_de_internet_ni_lleva_scripts_en_el_html():
    archivos = [*FRONTEND.glob("*.html"), *(FRONTEND / "js").glob("*.js")]
    assert len(archivos) > 15
    for f in archivos:
        s = f.read_text(encoding="utf-8")
        assert not re.search(r"\son\w+=[\"']", s), f"{f.name}: evento dentro del HTML"
        assert not re.search(r"(src|href)=\"(https?:)?//", s), f"{f.name}: recurso externo"
        assert "<script>" not in s and "<style" not in s, f.name
        for ruta in re.findall(r'(?:src|href)="((?:lib|js|css)/[^"?]+)', s):
            assert (FRONTEND / ruta).exists(), f"{f.name}: falta {ruta}"


def test_cada_boton_tiene_su_accion():
    for h in FRONTEND.glob("*.html"):
        s = h.read_text(encoding="utf-8")
        js = "".join((FRONTEND / "js" / n).read_text(encoding="utf-8")
                     for n in re.findall(r'src="js/([\w-]+\.js)', s))
        usadas = set(re.findall(r'data-(?:accion|cambio)="(\w+)"', s + js))
        registro = re.search(r"registrarAcciones\(\{ (.*?) \}\)", js)
        registradas = set(registro.group(1).split(", ")) if registro else set()
        assert usadas == registradas, h.name


# ── Historial ──

SIN_ANOTAR = {
    # tráfico del programa de captura, y tareas que no cambian lo que ve el hogar
    "analyze_single_flow", "analyze_batch_flows", "sync_vulnerabilities", "correlate_devices_vulnerabilities",
    "generate_recommendations_from_alert", "mark_as_read", "mark_all_as_read", "send_notification",
    "process_pending_notifications", "create_notification", "salir",
}


def test_toda_ruta_que_cambia_algo_se_anota():
    vistas, faltan = set(), set()
    for modulo in (alerts, api_auth, devices, notifications, recommendations, traffic, vulnerabilities):
        for r in modulo.router.routes:
            if r.methods & {"POST", "PUT", "PATCH", "DELETE"}:
                vistas.add(r.endpoint.__name__)
                if "anotar(" not in inspect.getsource(r.endpoint):
                    faltan.add(r.endpoint.__name__)
    assert faltan == SIN_ANOTAR, "ruta nueva sin anotar en el historial"
    assert len(vistas) > 20


@pytest.fixture
def nuevo(db, monkeypatch):
    monkeypatch.setattr(auth, "_N", 2**4)
    monkeypatch.setattr(auth, "freno", auth.Freno())
    app.dependency_overrides[get_db] = lambda: db
    monkeypatch.setattr(api_auth, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    yield lambda ip="127.0.0.1": TestClient(app, client=(ip, 5000))
    app.dependency_overrides.clear()


@pytest.fixture
def hogar(nuevo):
    c = nuevo()
    assert c.post("/api/auth/setup", json={"password": CLAVE}).status_code == 201
    return c


def _textos(c):
    return [e["description"] for e in c.get("/api/history/").json()["events"]]


@pytest.mark.acceso_real
def test_borrar_un_dispositivo_no_borra_su_historial(db, hogar):
    did = hogar.post("/api/devices/", json={"name": "Cámara de la sala", "ip_address": "192.168.1.50"}).json()["device"]["id"]
    hogar.patch(f"/api/devices/{did}?location=sala")
    assert hogar.delete(f"/api/devices/{did}").status_code == 200
    assert db.get(Device, did) is None
    assert _textos(hogar)[:3] == ["Se eliminó el dispositivo «Cámara de la sala»",
                                  "Se cambiaron los datos de «Cámara de la sala»",
                                  "Se añadió el dispositivo «Cámara de la sala»"]
    e = hogar.get("/api/history/").json()["events"][0]
    assert (e["account"], e["origin"]) == ("hogar", "este equipo")


@pytest.mark.acceso_real
def test_quedan_anotadas_las_entradas_y_los_intentos(hogar, nuevo):
    extrano = nuevo("192.168.1.77")
    for _ in range(3):
        extrano.post("/api/auth/login", json={"password": "incorrecta"})
    e = hogar.get("/api/history/").json()["events"][0]
    assert e["description"] == "3 intentos fallidos de entrar: se pausó la entrada"
    assert (e["account"], e["origin"]) == ("desconocida", "192.168.1.77")


@pytest.mark.acceso_real
def test_el_historial_es_solo_de_la_cuenta_del_hogar(hogar, nuevo):
    hogar.put("/api/auth/viewer", json={"password": VISOR})
    v = nuevo()
    assert v.get("/api/history/").status_code == 401
    v.post("/api/auth/login", json={"password": VISOR})
    assert v.get("/api/history/").status_code == 403


@pytest.mark.acceso_real
def test_un_cambio_que_falla_no_se_anota(db, hogar):
    antes = db.query(SecurityEvent).count()
    assert hogar.delete("/api/devices/99999").status_code == 404
    assert db.query(SecurityEvent).count() == antes

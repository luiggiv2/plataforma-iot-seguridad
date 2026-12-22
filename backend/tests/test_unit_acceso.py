"""Acceso al panel y a la API: contraseña, sesiones, «solo ver» y clave de captura."""
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app.api.auth import COOKIE
from app.database import get_db
from app.main import app
from app.models.account import HOGAR, SOLO_VER
from app.models.api_key import APIKey
from app.services import auth_service as auth

pytestmark = pytest.mark.acceso_real
CLAVE, OTRA, VISOR = "una frase para casa", "otra frase distinta", "frase para mirar"
PUBLICAS = {"/health", "/api/ready", "/api/health", "/api/auth/status", "/api/auth/setup",
            "/api/auth/login", "/api/auth/logout"}


@pytest.fixture(autouse=True)
def scrypt_ligero(monkeypatch):
    monkeypatch.setattr(auth, "_N", 2**4)
    monkeypatch.setattr(auth, "freno", auth.Freno())


@pytest.fixture
def nuevo(db):
    """Crea clientes independientes (otro navegador, otro equipo)."""
    app.dependency_overrides[get_db] = lambda: db
    yield lambda ip="127.0.0.1", **kw: TestClient(app, client=(ip, 5000), **kw)
    app.dependency_overrides.clear()


@pytest.fixture
def hogar(nuevo):
    c = nuevo()
    assert c.post("/api/auth/setup", json={"password": CLAVE}).status_code == 201
    return c


@pytest.fixture
def visor(nuevo, hogar):
    assert hogar.put("/api/auth/viewer", json={"password": VISOR}).status_code == 200
    c = nuevo()
    assert c.post("/api/auth/login", json={"password": VISOR}).json()["read_only"] is True
    return c


# ── Todo cerrado por defecto ──

def _operaciones():
    for ruta, metodos in app.openapi()["paths"].items():
        for m in metodos:
            if ruta not in PUBLICAS:
                yield m.upper(), ruta.replace("{cve_id}", "CVE-1").replace("{keyword}", "x")


def _concreta(ruta):
    import re
    return re.sub(r"\{\w+\}", "1", ruta)


def test_ninguna_ruta_de_datos_responde_sin_entrar(nuevo, hogar):
    c = nuevo()
    ops = list(_operaciones())
    assert len(ops) > 50
    abiertas = [(m, r) for m, r in ops if c.request(m, _concreta(r)).status_code != 401]
    assert abiertas == []


def test_tampoco_antes_de_crear_la_cuenta(nuevo):
    assert nuevo().get("/api/devices/").status_code == 401


def test_solo_ver_no_puede_cambiar_nada(visor):
    assert visor.get("/api/devices/").status_code == 200
    cambios = [(m, r) for m, r in _operaciones() if m not in ("GET", "HEAD")]
    permitidos = [(m, r) for m, r in cambios if visor.request(m, _concreta(r)).status_code != 403]
    assert permitidos == []


# ── Primera contraseña ──

def test_la_primera_contrasena_se_crea_una_vez(nuevo, hogar):
    assert hogar.get("/api/devices/").status_code == 200
    assert nuevo().post("/api/auth/setup", json={"password": OTRA}).status_code == 409


def test_la_primera_contrasena_solo_desde_el_equipo(nuevo):
    assert nuevo("192.168.1.30").post("/api/auth/setup", json={"password": CLAVE}).status_code == 403


def test_contrasena_corta(nuevo):
    assert nuevo().post("/api/auth/setup", json={"password": "corta"}).status_code == 422


def test_la_contrasena_no_se_guarda(db, hogar):
    guardada = auth.cuenta(db, HOGAR).password_hash
    assert CLAVE not in guardada and guardada.startswith("scrypt$")


# ── Entrar y salir ──

def test_entrar_y_salir(nuevo, hogar):
    c = nuevo()
    r = c.post("/api/auth/login", json={"password": CLAVE})
    assert r.json() == {"authenticated": True, "read_only": False}
    galleta = r.headers["set-cookie"].lower()
    assert "httponly" in galleta and "samesite=strict" in galleta and "max-age=2592000" in galleta
    assert c.get("/api/alerts/").status_code == 200
    c.post("/api/auth/logout")
    assert c.get("/api/alerts/").status_code == 401


def test_sin_mantener_la_sesion_la_cookie_dura_lo_que_el_navegador(nuevo, hogar):
    r = nuevo().post("/api/auth/login", json={"password": CLAVE, "remember": False})
    assert "max-age" not in r.headers["set-cookie"].lower()


def test_cookie_segura_con_https(nuevo, hogar):
    r = nuevo(base_url="https://localhost").post("/api/auth/login", json={"password": CLAVE})
    assert "secure" in r.headers["set-cookie"].lower()


def test_freno_a_los_intentos_fallidos(nuevo, hogar):
    c = nuevo()
    codigos = [c.post("/api/auth/login", json={"password": "incorrecta"}).status_code for _ in range(6)]
    assert codigos == [403] * 5 + [429]
    r = c.post("/api/auth/login", json={"password": CLAVE})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    # Otro equipo de la casa no queda bloqueado
    assert nuevo("127.0.0.2").post("/api/auth/login", json={"password": CLAVE}).status_code == 200


# ── Sesiones ──

def _firmar(datos, clave=None, alg="HS256"):
    return jwt.encode(datos, auth.clave_sesion() if clave is None else clave, algorithm=alg)


@pytest.mark.parametrize("caso", ["caducada", "otra_clave", "sin_firma", "sin_caducidad", "version_antigua", "basura"])
def test_sesiones_no_validas(db, nuevo, hogar, caso):
    ahora, v = int(time.time()), auth.cuenta(db).session_version
    base = {"sub": HOGAR, "ver": v, "rec": True, "iat": ahora, "exp": ahora + 600}
    token = {
        "caducada": lambda: _firmar({**base, "iat": ahora - 900, "exp": ahora - 300}),
        "otra_clave": lambda: _firmar(base, "x" * 40),
        "sin_firma": lambda: _firmar(base, "", "none"),
        "sin_caducidad": lambda: _firmar({k: x for k, x in base.items() if k != "exp"}),
        "version_antigua": lambda: _firmar({**base, "ver": v - 1}),
        "basura": lambda: "a.b.c",
    }[caso]()
    c = nuevo()
    c.cookies.set(COOKIE, token)
    assert c.get("/api/devices/").status_code == 401
    c.cookies.set(COOKIE, _firmar(base))
    assert c.get("/api/devices/").status_code == 200


def test_la_sesion_se_renueva_a_mitad_de_vida(db, nuevo, hogar):
    ahora = int(time.time())
    c = nuevo()
    c.cookies.set(COOKIE, _firmar({"sub": HOGAR, "ver": auth.cuenta(db).session_version, "rec": True,
                                   "iat": ahora - 900, "exp": ahora + 600}))
    assert COOKIE in c.get("/api/devices/").headers["set-cookie"]
    assert "set-cookie" not in hogar.get("/api/devices/").headers


def test_cambiar_la_contrasena_cierra_las_otras_sesiones(nuevo, hogar):
    otro = nuevo()
    otro.post("/api/auth/login", json={"password": CLAVE})
    assert hogar.post("/api/auth/password", json={"current": "no es", "password": OTRA}).status_code == 403
    assert hogar.post("/api/auth/password", json={"current": CLAVE, "password": OTRA}).status_code == 200
    assert hogar.get("/api/devices/").status_code == 200
    assert otro.get("/api/devices/").status_code == 401
    assert otro.post("/api/auth/login", json={"password": CLAVE}).status_code == 403


def test_cerrar_la_sesion_en_los_demas_equipos(hogar, visor):
    assert hogar.post("/api/auth/logout-all").status_code == 200
    assert hogar.get("/api/devices/").status_code == 200
    assert visor.get("/api/devices/").status_code == 401


def test_quitar_solo_ver_y_volver_a_crearlo_no_revive_sesiones(db, hogar, visor, monkeypatch):
    assert hogar.delete("/api/auth/viewer").status_code == 200
    assert visor.get("/api/devices/").status_code == 401
    monkeypatch.setattr(auth.time, "time", lambda t=time.time(): t + 60)
    hogar.put("/api/auth/viewer", json={"password": VISOR})
    assert visor.get("/api/devices/").status_code == 401


def test_las_dos_contrasenas_deben_ser_distintas(hogar):
    assert hogar.put("/api/auth/viewer", json={"password": CLAVE}).status_code == 400


# ── Otras páginas web ──

@pytest.mark.parametrize("cabeceras", [{"Origin": "http://evil.example"}, {"Origin": "http://127.0.0.1:9999"},
                                       {"Origin": "null"}, {"Sec-Fetch-Site": "same-site"}])
def test_otra_pagina_no_puede_hacer_cambios(hogar, cabeceras):
    for ruta in ("/api/notifications/read-all", "/api/auth/logout-all", "/api/auth/logout"):
        assert hogar.post(ruta, headers=cabeceras).status_code == 403
    assert hogar.post("/api/notifications/read-all", headers={"Origin": "http://testserver"}).status_code == 200


def test_nombre_de_equipo_desconocido(nuevo):
    assert nuevo().get("/api/auth/status", headers={"Host": "evil.example"}).status_code == 400


# ── Clave de captura ──

def test_clave_de_captura(db, nuevo):
    clave = auth.crear_clave_sensor(db)
    c = nuevo(headers={"X-API-Key": clave})
    assert c.get("/api/devices/").status_code == 200
    assert c.post("/api/traffic/analyze-batch", json={}).status_code == 422   # pasa el acceso
    for m, r in (("GET", "/api/alerts/"), ("POST", "/api/devices/"), ("DELETE", "/api/devices/1")):
        assert c.request(m, r).status_code == 403
    assert c.put("/api/auth/viewer", json={"password": VISOR}).status_code == 401
    assert db.query(APIKey).filter(APIKey.key == clave).count() == 0          # solo la huella


def test_clave_nueva_anula_la_anterior(db, nuevo):
    vieja, nueva = auth.crear_clave_sensor(db), auth.crear_clave_sensor(db)
    assert nuevo(headers={"X-API-Key": vieja}).get("/api/devices/").status_code == 401
    assert nuevo(headers={"X-API-Key": nueva}).get("/api/devices/").status_code == 200


# ── Clave que firma las sesiones ──

@pytest.mark.parametrize("valor", ["", "corta", "your-secret-key-change-this-in-production"])
def test_clave_de_sesion_propia_si_falta(monkeypatch, tmp_path, valor):
    monkeypatch.setattr(auth.settings, "secret_key", valor)
    monkeypatch.setattr(auth, "ARCHIVO_CLAVE_SESION", tmp_path / "s")
    auth.clave_sesion.cache_clear()
    try:
        clave = auth.clave_sesion()
        assert len(clave) >= 32 and clave != valor
        assert (tmp_path / "s").stat().st_mode & 0o077 == 0
        auth.clave_sesion.cache_clear()
        assert auth.clave_sesion() == clave
    finally:
        auth.clave_sesion.cache_clear()


def test_panel_servido_por_la_plataforma(nuevo):
    c = nuevo()
    assert "login.js" in c.get("/login.html").text
    assert c.get("/js/config.js").status_code == 200
    assert c.get("/").status_code == 200
    assert c.get("/README.md").status_code == 404

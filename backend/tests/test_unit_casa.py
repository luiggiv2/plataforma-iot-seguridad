"""HTTPS en casa: certificado propio, nombres admitidos y primera contraseña con código."""
import ssl
import stat
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from app import casa
from app.api import auth as api_auth
from app.database import get_db
from app.main import app
from app.services import auth_service as auth
from app.utils.proteccion import NombrePermitido


@pytest.fixture
def carpeta(tmp_path, monkeypatch):
    c = tmp_path / ".certificados"
    monkeypatch.setattr(casa, "CARPETA", c)
    for n, f in (("CA", "ca.crt"), ("CA_CLAVE", "ca.key"), ("CERT", "s.crt"), ("CLAVE", "s.key")):
        monkeypatch.setattr(casa, n, c / f)
    monkeypatch.setenv("CASA_DIRECCIONES", "192.168.1.10")
    monkeypatch.setenv("CASA_NOMBRE", "Equipo.lan")
    return c


def _cert(ruta):
    return x509.load_pem_x509_certificate(ruta.read_bytes())


def _saludo(nombre):
    """Conexión TLS en memoria como la haría el móvil con el certificado instalado."""
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.load_cert_chain(casa.CERT, casa.CLAVE)
    cli = ssl.create_default_context(cafile=str(casa.CA))
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    c, s = cli.wrap_bio(a, b, server_hostname=nombre), srv.wrap_bio(b, a, server_side=True)
    for _ in range(6):
        for lado in (c, s):
            try:
                lado.do_handshake()
            except ssl.SSLWantReadError:
                pass
    return c.version()


def test_el_movil_acepta_las_direcciones_de_casa_y_ninguna_otra(carpeta):
    assert casa.preparar()
    for bueno in ("192.168.1.10", "equipo.local", "localhost", "127.0.0.1"):
        assert _saludo(bueno).startswith("TLSv1.")
    for malo in ("192.168.1.11", "banco.com"):
        with pytest.raises(ssl.SSLCertVerificationError):
            _saludo(malo)


def test_la_autoridad_no_vale_para_internet(carpeta, monkeypatch):
    casa.preparar()
    monkeypatch.setattr(casa, "nombres", lambda: ["banco.com"])
    casa._crear_servidor(datetime.now(timezone.utc), ["192.168.1.10"])
    with pytest.raises(ssl.SSLCertVerificationError, match="permitted subtree"):
        _saludo("banco.com")


def test_se_reutiliza_y_se_renueva_cuando_toca(carpeta, monkeypatch):
    casa.preparar()
    ca, huella = casa.CA.read_bytes(), casa.huella()
    assert not casa.preparar()
    monkeypatch.setenv("CASA_DIRECCIONES", "192.168.1.77")      # el router cambió la IP
    assert casa.preparar() and _saludo("192.168.1.77")
    casa._crear_servidor(datetime.now(timezone.utc) - timedelta(days=350), ["127.0.0.1", "192.168.1.77"])
    assert casa.preparar()                                       # estaba por caducar
    assert casa.CA.read_bytes() == ca and casa.huella() == huella   # el móvil no nota nada
    assert (_cert(casa.CERT).not_valid_after_utc - datetime.now(timezone.utc)).days < 398


def test_las_claves_solo_las_lee_su_dueno(carpeta):
    casa.preparar()
    assert stat.S_IMODE(carpeta.stat().st_mode) == 0o700
    for clave in (casa.CA_CLAVE, casa.CLAVE):
        assert stat.S_IMODE(clave.stat().st_mode) == 0o600
    assert b"PRIVATE" not in casa.CA.read_bytes()


def test_no_se_anuncian_direcciones_publicas(monkeypatch):
    monkeypatch.setenv("CASA_DIRECCIONES", "8.8.8.8, 10.0.0.5, x")
    assert casa.direcciones() == ["10.0.0.5"]


@pytest.mark.parametrize("host, codigo", [
    ("localhost:8000", 200), ("192.168.1.10:8443", 200), ("[::1]:8000", 200),
    ("web-ajena.com", 400), ("192.168.1.10.web-ajena.com", 400), ("", 400),
])
def test_nombres_admitidos(host, codigo):
    async def dentro(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    c = TestClient(NombrePermitido(dentro, ["localhost"]))
    assert c.get("/", headers={"host": host}).status_code == codigo


def test_datos_para_el_movil(carpeta, monkeypatch):
    c = TestClient(app)
    app.dependency_overrides[api_auth.exigir_hogar] = lambda: None
    try:
        monkeypatch.setattr(casa, "puerto", None)
        assert c.get("/api/casa").json() == {"active": False} and c.get("/casa.crt").status_code == 404
        casa.preparar()
        monkeypatch.setattr(casa, "puerto", 8443)
        d = c.get("/api/casa").json()
        assert d["links"] == ["https://192.168.1.10:8443", "https://equipo.local:8443"]
        assert d["qr"].startswith("data:image/svg+xml;base64,")
        assert c.get("/casa.crt").content == casa.CA.read_bytes()
    finally:
        app.dependency_overrides.pop(api_auth.exigir_hogar, None)


@pytest.mark.acceso_real
def test_primera_contrasena_desde_otro_equipo_pide_el_codigo(db, monkeypatch):
    monkeypatch.setattr(auth, "_N", 2**4)
    monkeypatch.setattr(auth, "freno", auth.Freno())
    app.dependency_overrides[get_db] = lambda: db
    try:
        c = TestClient(app, client=("192.168.1.30", 5000))
        assert c.get("/api/auth/status").json()["needs_code"] is True
        poner = lambda **k: c.post("/api/auth/setup", json={"password": "una frase para casa", **k}).status_code
        assert [poner(), poner(code="1"), poner(code="00000000x"), poner(code="2")] == [403, 403, 403, 429]
        monkeypatch.setattr(auth, "freno", auth.Freno())
        k = auth.codigo_inicial()
        assert poner(code=f"{k[:4]} {k[4:]}") == 201
        assert TestClient(app).get("/api/auth/status").json() == {"configured": True, "authenticated": False}
    finally:
        app.dependency_overrides.clear()

"""Reconocimiento de aparatos: lectura de anuncios, identificación, inventario y fallas."""
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reconocimiento"))
import anuncios  # noqa: E402
import escuchar  # noqa: E402
import simular  # noqa: E402

import app.tasks.buscar_fallas as tarea  # noqa: E402
from app.api import auth as api_auth, devices as api_devices  # noqa: E402
from app.database import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.alert import Alert, AlertStatus  # noqa: E402
from app.models.device import Device  # noqa: E402
from app.models.device_vulnerability import DeviceVulnerability  # noqa: E402
from app.services import reconocimiento as rec  # noqa: E402
from app.services.correlation_service import CorrelationService  # noqa: E402
from app.services.nvd_service import NVDService  # noqa: E402


def pistas(fabricar):
    inv = anuncios.Inventario()
    escuchar.leer_captura(simular.captura(fabricar()), inv)
    simulados = [a for a in inv.tomar() if not a["mac"].startswith("02:")]
    assert len(simulados) == 1
    return simulados[0]


@pytest.mark.parametrize("fabricar, nombre, tipo, version", [
    (simular.camara, "TP-Link Tapo C200", "camera", None),
    (simular.puente, "Philips Hue Bridge", "gateway", None),
    (simular.interruptor, "Shelly Pro 4PM", "switch", "0.11.0"),
    (simular.altavoz, "Sonos One", "smart_speaker", "70.3-35220"),
    (simular.desconocido, "ESP_000005", "unknown", None),
])
def test_del_paquete_a_la_propuesta(fabricar, nombre, tipo, version):
    o = pistas(fabricar)
    p = rec.identificar(o)
    assert (p["name"], p["device_type"], p["firmware_version"]) == (nombre, tipo, version)
    assert o["ip"].startswith("192.0.2.") and p["reasons"]


def test_paquetes_danados_no_rompen_el_lector():
    azar = random.Random(7)
    buenos = [p for f in (simular.camara, simular.puente, simular.interruptor, simular.altavoz) for p in f()]
    for p in buenos:
        for corte in range(len(p)):
            anuncios.leer(1, p[:corte])
        for _ in range(300):
            b = bytearray(p)
            for _ in range(4):
                b[azar.randrange(len(b))] = azar.randrange(256)
            anuncios.leer(1, bytes(b))
    # nombre mDNS que se apunta a sí mismo
    bucle = b"\0\0\x84\0\0\0\0\1\0\0\0\0" + b"\xc0\x0c" + b"\0" * 10
    assert anuncios.leer(1, simular.udp(b"\x00\x11\x22\x33\x44\x55", "192.0.2.9", "224.0.0.251", 5353, 5353, bucle)) is None


def test_mac():
    assert rec.normalizar_mac("54-A7-03-00-00-01") == "54:a7:03:00:00:01"
    assert [rec.normalizar_mac(m) for m in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "00:00:00:00:00:00", "x")] == [None] * 4
    assert rec.identificar({"mac": "da:a1:19:00:00:01"})["device_type"] == "phone"


# ── coincidencia de fallas ───────────────────────────────────────────────────

def _base(db, make_device, make_vulnerability, marca, modelo, version, productos, texto="x"):
    d = make_device(manufacturer=marca, model=modelo)
    d.firmware_version = version
    v = make_vulnerability()
    v.affected_products, v.description = productos, texto
    return CorrelationService(db)._match_basis(d, v)


def cpe(vendor, producto, version="*", **limites):
    return [{"cpe": f"cpe:2.3:o:{vendor}:{producto}:{version}:*:*:*:*:*:*:*", **limites}]


@pytest.mark.parametrize("marca, modelo, version, productos, esperado", [
    ("TP-Link", "Tapo C200", None, cpe("tp-link", "tapo_c200_firmware", version_end_incl="1.1.15"), "cpe"),
    ("TP-Link", "Tapo C200", "1.1.15", cpe("tp-link", "tapo_c200_firmware", version_end_incl="1.1.15"), "version"),
    ("TP-Link", "Tapo C200", "1.1.16", cpe("tp-link", "tapo_c200_firmware", version_end_incl="1.1.15"), None),
    ("TP-Link", "Tapo C200", "1.4.6", cpe("tp-link", "tapo_c200_firmware", version_end="1.4.6"), None),
    ("TP-Link", "Tapo C200", "2.0", cpe("tp-link", "tapo_c200_firmware", version_start_excl="2.0"), None),
    ("TP-Link", "Tapo C200", None, cpe("tp-link", "tapo_c210_firmware"), None),
    ("TP-Link", None, None, cpe("tp-link", "tapo_c200_firmware"), None),
    ("Shelly", "Pro 4PM", "0.11.0", cpe("shelly", "pro_4pm_firmware", "0.11.0"), "version"),
    ("Shelly", "Pro 4PM", "1.6.0", cpe("shelly", "pro_4pm_firmware", "0.11.0"), None),
    ("Sonos", "One", "70.3-35220", cpe("sonos", "one_firmware", "70.3-35220"), "version"),
    ("Sonos", "One", "70.3-35220", cpe("sonos", "one_sl_firmware"), None),
    ("Philips", "Hue Bridge", None, cpe("philips", "hue_bridge_v2_firmware", version_end="1975170000"), "cpe"),
    ("D-Link", "DCS-5030L", None, cpe("dlink", "dcs-5030l_firmware"), "cpe"),
])
def test_coincidencia_por_producto(db, make_device, make_vulnerability, marca, modelo, version, productos, esperado):
    assert _base(db, make_device, make_vulnerability, marca, modelo, version, productos) == esperado


@pytest.mark.parametrize("marca, modelo, texto, esperado", [
    ("Philips", "Hue Bridge", "Philips Hue Bridge HomeKit bypass", "descripcion"),
    ("Philips", "Hue Bridge", "Philips Hue Bridge Pro SQL injection", None),
    ("TP-Link", "Tapo C200", "Tapo C120 v1 and C200 V5 contain a flaw", "descripcion"),
    ("Sonos", "One", "In certain Sonos products, one of the drivers", None),
    ("Sonos", "One", "Affects Sonos One speakers", "descripcion"),
])
def test_coincidencia_por_texto(db, make_device, make_vulnerability, marca, modelo, texto, esperado):
    assert _base(db, make_device, make_vulnerability, marca, modelo, None, [], texto) == esperado


def test_nvd_guarda_los_limites_incluidos():
    cve = {"cve": {"id": "CVE-1", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "c", "versionEndIncluding": "1.1.15", "versionStartExcluding": "1.0"}]}]}]}}
    p = NVDService().parse_cve_data(cve)["affected_products"][0]
    assert (p["version_end_incl"], p["version_start_excl"]) == ("1.1.15", "1.0")


# ── plataforma ───────────────────────────────────────────────────────────────

@pytest.fixture
def api(db, monkeypatch):
    """La API con la búsqueda anotada en vez de hecha."""
    pedidas = []
    monkeypatch.setattr(api_devices, "buscar_fallas", pedidas.append)
    app.dependency_overrides[get_db] = lambda: db
    c = TestClient(app)
    c.pedidas = pedidas
    yield c
    app.dependency_overrides.pop(get_db, None)


def enviar(c, *aparatos, simulado=True):
    r = c.post("/api/devices/discovered", json={"devices": list(aparatos), "simulado": simulado})
    assert r.status_code == 200, r.text
    return r.json()["devices"]


def test_aparece_una_vez_y_se_pone_al_dia(db, api):
    a = pistas(simular.interruptor)
    primero, = enviar(api, a)
    segundo, = enviar(api, {**a, "ip": "192.0.2.99", "txt": {**a["txt"], "ver": "1.6.0"}})
    assert primero["nuevo"] and not segundo["nuevo"] and primero["id"] == segundo["id"]
    d = db.get(Device, primero["id"])
    assert (d.ip_address, d.firmware_version) == ("192.0.2.99", "1.6.0")
    assert api.pedidas == [d.id, d.id]      # al aparecer y al cambiar de versión
    enviar(api, {**a, "ip": "192.0.2.99", "txt": {**a["txt"], "ver": "1.6.0"}})
    assert len(api.pedidas) == 2
    visto = next(x for x in api.get("/api/devices/").json()["devices"] if x["id"] == d.id)
    assert visto["recognition"]["estado"] == "por_confirmar" and visto["recognition"]["simulado"]


def test_lo_confirmado_no_se_pisa(db, api):
    a = pistas(simular.camara)
    d, = enviar(api, a)
    r = api.post(f"/api/devices/{d['id']}/recognize", json={"reconocido": True, "name": "Cámara del patio"})
    assert r.status_code == 200 and r.json()["device"]["recognition"]["estado"] == "confirmado"
    enviar(api, a)
    assert db.get(Device, d["id"]).hostname == "Cámara del patio"


def test_desconocido_avisa_y_confirmarlo_cierra_el_aviso(db, api):
    d, = enviar(api, pistas(simular.desconocido))
    for _ in range(2):
        assert api.post(f"/api/devices/{d['id']}/recognize", json={"reconocido": False}).status_code == 200
    aviso, = db.query(Alert).filter(Alert.device_id == d["id"]).all()
    assert aviso.status == AlertStatus.ACTIVE
    api.post(f"/api/devices/{d['id']}/recognize", json={"reconocido": True, "manufacturer": "Sonoff", "model": "Mini R4"})
    assert aviso.status == AlertStatus.RESOLVED and api.pedidas == [d["id"]]


def test_la_ip_pasa_al_aparato_nuevo(db, api):
    a, b = pistas(simular.camara), pistas(simular.altavoz)
    d1, = enviar(api, a)
    enviar(api, {**b, "ip": a["ip"]})
    assert db.get(Device, d1["id"]).ip_address is None


def test_el_anadido_a_mano_sin_mac_no_se_duplica(db, api):
    r = api.post("/api/devices/", json={"name": "Mi cámara", "ip_address": "192.0.2.21"})
    assert r.status_code == 201
    d, = enviar(api, pistas(simular.camara), simulado=False)
    assert d["id"] == r.json()["device"]["id"] and not d["nuevo"]
    assert db.get(Device, d["id"]).mac_address == "54:a7:03:00:00:01"


def test_borrar_la_simulacion_no_toca_lo_demas(db, api, make_device):
    real = make_device()
    enviar(api, pistas(simular.camara), pistas(simular.puente))
    assert api.delete("/api/devices/simulated").json() == {"borrados": 2}
    assert [d.id for d in db.query(Device)] == [real.id]


def test_la_clave_de_captura_puede_enviar_y_nada_mas():
    assert ("POST", "/api/devices/discovered") in api_auth.RUTAS_SENSOR
    assert ("DELETE", "/api/devices/simulated") in api_auth.RUTAS_SENSOR
    assert not any("recognize" in ruta for _, ruta in api_auth.RUTAS_SENSOR)


# ── búsqueda en NVD ──────────────────────────────────────────────────────────

def _cve(numero, texto, criterio, **limites):
    return {"cve": {"id": numero, "descriptions": [{"lang": "en", "value": texto}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criterio, **limites}]}]}]}}


@pytest.fixture
def nvd(db, monkeypatch):
    respuestas = {"valor": None}
    monkeypatch.setattr(tarea, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(tarea, "PAUSA", 0)
    monkeypatch.setattr(tarea.explotacion, "_bajar", lambda url, **k: None)
    monkeypatch.setattr(NVDService, "_make_request", lambda self, url, params: respuestas["valor"])
    return respuestas


def test_busca_asocia_y_agrupa(db, api, nvd):
    fw = "cpe:2.3:o:shelly:pro_4pm_firmware"
    nvd["valor"] = {"vulnerabilities": [
        _cve("CVE-2023-33383", "Shelly", f"{fw}:0.11.0:*:*:*:*:*:*:*"),
        _cve("CVE-2099-0001", "Shelly", f"{fw}:*:*:*:*:*:*:*:*"),
        _cve("CVE-2099-0002", "Shelly", f"{fw}:-:*:*:*:*:*:*:*"),
        _cve("CVE-2099-0003", "Otro", "cpe:2.3:o:shelly:plus_1_firmware:*:*:*:*:*:*:*:*")]}
    a = pistas(simular.interruptor)
    d, = enviar(api, a)
    tarea.buscar_fallas(d["id"])
    tarea.buscar_fallas(d["id"])            # repetirla no duplica
    titulos = sorted(x.title for x in db.query(Alert).filter(Alert.device_id == d["id"]))
    assert titulos == ["2 posibles fallas conocidas en Shelly Pro 4PM", "Vulnerabilidad CVE-2023-33383 en Shelly Pro 4PM"]
    assert rec.ficha(db.get(Device, d["id"]))["busqueda"]["estado"] == "lista"

    # se actualiza el software: la que solo afectaba a la 0.11.0 se cierra
    enviar(api, {**a, "txt": {**a["txt"], "ver": "1.6.0"}})
    tarea.buscar_fallas(d["id"])
    abiertas = [v.vulnerability.cve_id for v in db.query(DeviceVulnerability).filter_by(device_id=d["id"], status="open")]
    assert sorted(abiertas) == ["CVE-2099-0001", "CVE-2099-0002"]
    activa, = db.query(Alert).filter(Alert.device_id == d["id"], Alert.status == AlertStatus.ACTIVE)
    assert activa.title.startswith("2 posibles")


def test_sin_internet_se_dice_y_se_reintenta(db, api, nvd):
    a = pistas(simular.camara)
    d, = enviar(api, a)
    tarea.buscar_fallas(d["id"])
    device = db.get(Device, d["id"])
    assert rec.ficha(device)["busqueda"]["estado"] == "sin_conexion"
    assert not rec.necesita_busqueda(device, cambio=False)
    rec.guardar_ficha(device, busqueda={"estado": "sin_conexion",
                                        "cuando": (datetime.utcnow() - timedelta(minutes=11)).isoformat()})
    assert rec.necesita_busqueda(device, cambio=False)

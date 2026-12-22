"""Uso local de la plataforma.

- El servidor escucha solo en 127.0.0.1 por defecto (uso local).
- Las rutas de bloqueo están desactivadas: la plataforma no presenta un bloqueo como ejecutado.
- Una coincidencia CVE sin versión comprobada se presenta como "posible", no como un hecho.
"""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.services.correlation_service import CorrelationService

BACKEND = Path(__file__).resolve().parents[1]


def test_servidor_escucha_solo_en_local_por_defecto():
    src = (BACKEND / "run_server.py").read_text(encoding="utf-8")
    assert "default='127.0.0.1'" in src
    assert "default='0.0.0.0'" not in src


@pytest.fixture
def client(db):
    from app.main import app
    from app.database import get_db

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.mark.parametrize("ruta", ["block", "unblock"])
def test_rutas_de_bloqueo_desactivadas_por_defecto(client, make_device, ruta):
    assert settings.device_block_endpoints_enabled is False
    dev = make_device()
    r = client.post(f"/api/devices/{dev.id}/{ruta}", json={})
    assert r.status_code == 403
    assert "no bloquea" in r.json()["detail"]


def test_ruta_de_bloqueo_solo_registro_si_se_activa(client, make_device, monkeypatch):
    monkeypatch.setattr(settings, "device_block_endpoints_enabled", True)
    dev = make_device()
    r = client.post(f"/api/devices/{dev.id}/block", json={})
    assert r.status_code == 200


def _cve(make_vulnerability, version_start=None, version_end=None):
    v = make_vulnerability(cvss_score=9.8, severity="critical")
    v.affected_products = [{"cpe": "cpe:2.3:h:d-link:dcs-5030l:-:*:*:*:*:*:*:*",
                            "version_start": version_start, "version_end": version_end}]
    return v


def test_coincidencia_sin_version_es_posible(db, make_device, make_vulnerability):
    dev = make_device(manufacturer="D-Link", model="DCS-5030L")
    dev.firmware_version = None
    svc = CorrelationService(db)
    assert svc._match_basis(dev, _cve(make_vulnerability)) == "cpe"


def test_version_dentro_del_rango_es_comprobada(db, make_device, make_vulnerability):
    dev = make_device(manufacturer="D-Link", model="DCS-5030L")
    dev.firmware_version = "1.07.02"
    svc = CorrelationService(db)
    assert svc._match_basis(dev, _cve(make_vulnerability, version_end="1.10")) == "version"
    # fuera del rango: ya no coincide por CPE (comparación numérica: 1.10 > 1.9)
    dev.firmware_version = "1.10"
    assert svc._match_basis(dev, _cve(make_vulnerability, version_end="1.9")) is None


def test_alerta_de_posible_vulnerabilidad(db, make_device, make_vulnerability):
    dev = make_device(manufacturer="D-Link", model="DCS-5030L", hostname="Cámara del patio")
    vuln = _cve(make_vulnerability)
    alerta = CorrelationService(db)._create_vulnerability_alert(dev, vuln, "cpe")
    assert alerta.title.startswith("Posible vulnerabilidad")
    assert alerta.alert_metadata["aplicabilidad_comprobada"] is False
    assert "no el riesgo" in alerta.description

"""Riesgo de un aparato y de la casa."""
from datetime import datetime, timedelta
from types import SimpleNamespace as N

import pytest

from app.models.alert import Alert, AlertStatus, AlertType
from app.models.device import DeviceStatus
from app.models.device_vulnerability import DeviceVulnerability
from app.services import explotacion
from app.services.correlation_service import CorrelationService
from app.services.riesgo import evaluar, seguridad_de_la_casa

COMPROBADA = "Correlación automática; coincidencia: version"
POSIBLE = "Correlación automática; coincidencia: cpe (posible: versión no comprobada)"


def falla(gravedad="high", av="N", nota=COMPROBADA, epss=None, kev=None, status="open"):
    return N(status=status, notes=nota, vulnerability=N(
        severity=gravedad, cvss_vector=f"CVSS:3.1/AV:{av}/AC:L", cvss_score=8.0, epss=epss, exploited_since=kev))


def ataque(gravedad="high", dias=0, tipo=AlertType.MALICIOUS_TRAFFIC, status=AlertStatus.ACTIVE, **meta):
    return N(status=status, alert_type=tipo, severity=gravedad, alert_metadata=meta,
             last_seen=None, created_at=datetime.utcnow() - timedelta(days=dias))


def aparato(fallas=(), alertas=(), estado=None, status=DeviceStatus.ACTIVE, model="M"):
    return N(vulnerabilities=list(fallas), alerts=list(alertas), status=status, model=model,
             device_metadata={"reconocimiento": {"estado": estado}} if estado else None)


def test_las_posibles_no_suben_el_riesgo_pero_se_dicen():
    r = evaluar(aparato([falla("critical", nota=POSIBLE, kev=datetime.utcnow()) for _ in range(20)]))
    assert (r["puntos"], r["nivel"], r["posibles"], r["comprobadas"]) == (0, "ATTENTION", 20, 0)
    assert r["que_hacer"][0].startswith("Compruébalo pronto")


@pytest.mark.parametrize("d, nivel", [
    (aparato(), "HEALTHY"),
    (aparato([falla("low")]), "ATTENTION"),
    (aparato([falla("high")]), "ATTENTION"),
    (aparato([falla("critical")]), "WARNING"),
    (aparato([falla("high", kev=datetime.utcnow())]), "CRITICAL"),
    (aparato([falla("high", av="P", kev=datetime.utcnow())]), "ATTENTION"),
    (aparato([falla("medium") for _ in range(50)]), "ATTENTION"),
    (aparato(alertas=[ataque("medium")]), "ATTENTION"),
    (aparato(alertas=[ataque("high")]), "WARNING"),
    (aparato(alertas=[ataque("critical")]), "CRITICAL"),
    (aparato([falla("critical")], [ataque("high")]), "CRITICAL"),
    (aparato(estado="desconocido"), "ATTENTION"),
    (aparato(alertas=[ataque("medium") for _ in range(50)]), "WARNING"),
])
def test_niveles(d, nivel):
    assert evaluar(d)["nivel"] == nivel


def test_orden_logico():
    p = lambda *f, **k: evaluar(aparato(f, **k))["puntos"]
    assert p(falla(av="N")) > p(falla(av="A")) > p(falla(av="L")) > p(falla(av="P")) > 0
    assert p(falla(epss=0.5)) > p(falla(epss=0.01)) == p(falla())
    assert p(falla(), falla()) > p(falla())
    assert p(alertas=[ataque()]) > p(alertas=[ataque(dias=10)]) > p(alertas=[ataque(dias=40)]) > 0


def test_nada_se_cuenta_dos_veces():
    solo = evaluar(aparato([falla()]))["puntos"]
    assert evaluar(aparato([falla()], [ataque(tipo=AlertType.VULNERABILITY_FOUND)]))["puntos"] == solo
    des = evaluar(aparato(estado="desconocido"))["puntos"]
    assert evaluar(aparato(estado="desconocido", alertas=[ataque(
        "medium", tipo=AlertType.SUSPICIOUS_BEHAVIOR, origen="reconocimiento")]))["puntos"] == des
    assert evaluar(aparato([falla(status="resolved")], [ataque(status=AlertStatus.FALSE_POSITIVE)]))["puntos"] == 0


def test_sin_modelo_se_dice():
    assert "No se sabe el modelo" in evaluar(aparato(model=None))["motivos"][0]


def test_la_casa():
    assert seguridad_de_la_casa([]) == seguridad_de_la_casa([0, 0]) == 100
    # un aparato crítico no se diluye entre muchos sanos
    assert seguridad_de_la_casa([80] + [0] * 30) == 20
    assert seguridad_de_la_casa([20, 20]) < seguridad_de_la_casa([20])


# ── de posible a comprobada ──────────────────────────────────────────────────

@pytest.fixture
def camara(db, make_device, make_vulnerability):
    d = make_device(manufacturer="TP-Link", model="Tapo C200")
    d.firmware_version = None
    for limite in ("1.1.15", "1.4.6"):
        v = make_vulnerability(severity="high")
        v.affected_products = [{"cpe": "cpe:2.3:o:tp-link:tapo_c200_firmware:*:*:*:*:*:*:*:*", "version_end": limite}]
    db.flush()
    return d


def activas(db, d):
    db.expire_all()
    return sorted(a.title for a in db.query(Alert).filter(Alert.device_id == d.id, Alert.status == AlertStatus.ACTIVE))


def test_apuntar_la_version_aclara_las_posibles(db, camara):
    s = CorrelationService(db)
    assert s.correlate_device(camara.id) == (2, 1)
    assert activas(db, camara)[0].startswith("2 posibles") and evaluar(camara)["puntos"] == 0
    camara.firmware_version = "1.2.0 Build 230101"
    s.correlate_device(camara.id)
    db.expire_all()
    r = evaluar(camara)
    assert (r["comprobadas"], r["posibles"]) == (1, 0) and r["puntos"] > 0
    titulo, = activas(db, camara)
    assert titulo.startswith("Vulnerabilidad CVE")
    camara.firmware_version = "1.4.6"
    s.correlate_device(camara.id)
    assert activas(db, camara) == [] and evaluar(camara)["nivel"] == "HEALTHY"


def test_ya_esta_al_dia(db, camara):
    s = CorrelationService(db)
    s.correlate_device(camara.id)
    db.expire_all()
    assert s.retirar_posibles(camara) == 2
    assert activas(db, camara) == [] and evaluar(camara)["nivel"] == "HEALTHY"
    assert s.correlate_device(camara.id) == (0, 0)      # no vuelven solas
    camara.firmware_version = "1.0"                     # salvo que la versión diga lo contrario
    s.correlate_device(camara.id)
    db.expire_all()
    assert evaluar(camara)["comprobadas"] == 2


def test_datos_de_explotacion(db, make_vulnerability, monkeypatch):
    a, b = make_vulnerability(), make_vulnerability()
    monkeypatch.setitem(explotacion._kev, "cuando", None)
    monkeypatch.setattr(explotacion, "_bajar", lambda url, **k:
                        {"vulnerabilities": [{"cveID": a.cve_id, "dateAdded": "2026-01-10"}]} if url == explotacion.KEV_URL
                        else {"data": [{"cve": b.cve_id, "epss": "0.72"}]})
    explotacion.actualizar(db, [a, b])
    assert a.exploited_since == datetime(2026, 1, 10) and b.epss == 0.72 and b.exploited_since is None
    monkeypatch.setitem(explotacion._kev, "cuando", None)
    monkeypatch.setattr(explotacion, "_bajar", lambda url, **k: None)
    explotacion.actualizar(db, [a, b])                  # sin internet no se pierde nada
    assert b.epss == 0.72

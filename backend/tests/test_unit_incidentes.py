"""Incidentes, respuesta de la casa y borrado de datos antiguos."""
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import get_db
from app.main import app
from app.models.alert import Alert, AlertSeverity, AlertStatus, AlertType
from app.models.device import Device
from app.models.notification import Notification, NotificationType
from app.models.security_event import SecurityEvent
from app.models.traffic_analysis import TrafficAnalysis
from app.services import incidentes
from app.services.alert_service import AlertService
from app.services.riesgo import evaluar
from app.tasks.retencion import borrar_antiguos


@pytest.fixture
def aparato(db):
    d = Device(hostname="Cámara", ip_address="192.0.2.21", mac_address="54:a7:03:00:00:01", device_type="camera")
    db.add(d)
    db.commit()
    return d


@pytest.fixture
def api(db):
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.pop(get_db, None)


def _meta(tipo="DoS_DDoS", accion="isolate", n=10):
    return {"total_flows": n, "malicious_count": n - 1, "anomaly_count": 0, "attack_types": {tipo: n - 1},
            "primary_attack": tipo, "recommendation": {"action": accion, "reasoning": "x"}}


def _pasa(db, d, tipo="DoS_DDoS", **k):
    m = _meta(tipo, **k)
    return incidentes.registrar(AlertService(db), d.id, incidentes.titulo(m), incidentes.descripcion(m), m)


def test_lo_repetido_es_una_sola_alerta(db, aparato):
    a, estado = _pasa(db, aparato)
    b, otra = _pasa(db, aparato, accion="monitor")
    assert (estado, otra) == ("nueva", "repetida") and a.id == b.id and b.occurrences == 2
    m = b.alert_metadata
    assert (m["total_flows"], m["malicious_count"], m["attack_types"]) == (20, 18, {"DoS_DDoS": 18})
    assert "18 de 20" in b.title and m["recommendation"]["action"] == "isolate"   # la más prudente


def test_otro_ataque_u_otro_aparato_es_otra_alerta(db, aparato):
    otro = Device(hostname="Otro", ip_address="192.0.2.22", mac_address="54:a7:03:00:00:02")
    db.add(otro)
    db.commit()
    assert [_pasa(db, aparato)[1], _pasa(db, aparato, "Reconnaissance")[1], _pasa(db, otro)[1]] == ["nueva"] * 3


def test_una_deteccion_suelta_y_un_lote_se_juntan(db, aparato):
    incidentes.registrar(AlertService(db), aparato.id, "suelta", "", {"attack_type": "DoS_DDoS", "is_anomaly": True})
    a, estado = _pasa(db, aparato)
    assert estado == "repetida" and (a.alert_metadata["total_flows"], a.alert_metadata["anomaly_count"]) == (11, 1)


def test_tras_un_dia_en_calma_o_resuelta_es_nueva(db, aparato):
    a, _ = _pasa(db, aparato)
    a.created_at = datetime.utcnow() - timedelta(hours=25)
    db.flush()
    b, estado = _pasa(db, aparato)
    assert estado == "nueva"
    b.status, b.resolved = AlertStatus.RESOLVED, True
    db.flush()
    assert _pasa(db, aparato)[1] == "nueva"


def test_al_insistir_pasa_a_critica_con_un_solo_aviso_mas(db, aparato, monkeypatch):
    avisos = []
    monkeypatch.setattr(AlertService, "notificar", lambda self, a: avisos.append(a.severity))
    for _ in range(9):
        a, _e = _pasa(db, aparato)
    assert a.severity == AlertSeverity.CRITICAL and len(avisos) == 2
    assert db.query(Alert).count() == 1      # sin «Ataque repetido» aparte


def test_falsa_alarma_no_cuenta_ni_molesta(db, aparato, api):
    a, _ = _pasa(db, aparato)
    db.commit()
    assert evaluar(aparato)["puntos"] > 0
    r = api.post(f"/api/alerts/{a.id}/verdict", json={"verdict": "false_alarm"})
    assert r.status_code == 200 and r.json()["alert"]["status"] == "false_positive"
    db.refresh(aparato)
    assert evaluar(aparato)["puntos"] == 0 and aparato.risk_score == 0
    assert all(x.status == "dismissed" for x in a.recommendations)

    b, estado = _pasa(db, aparato)
    assert estado == "silenciada" and b.id == a.id and b.alert_metadata["tras_responder"] == 1
    assert _pasa(db, aparato, "Reconnaissance")[1] == "nueva"      # otro ataque sí avisa


def _responde_falsa(db, a, hace_horas):
    incidentes.responder(a, "false_alarm")
    a.verdict_at = datetime.utcnow() - timedelta(hours=hace_horas)
    db.flush()


@pytest.mark.parametrize("horas, estado", [
    ([0.9], "silenciada"), ([1.1], "nueva"),                       # la primera vez, 1 hora
    ([10, 7.9], "silenciada"), ([10, 8.1], "nueva"),               # confirmada, 8
    ([60, 40, 23.9], "silenciada"), ([60, 40, 24.1], "nueva"),     # y desde la tercera, 24
    ([2.2, 2.1, 2.0], "nueva"),                                     # tres seguidas valen por una
    ([800, 780, 2], "nueva"),                                       # lo de hace más de un mes no cuenta
])
def test_el_silencio_crece_al_confirmarse(db, aparato, horas, estado):
    m = _meta()
    for h in horas:
        a = AlertService(db).create_alert(aparato.id, "malicious_traffic", "x", "", metadata={**m, "max_lote": 9})
        a.created_at = datetime.utcnow() - timedelta(hours=h)
        _responde_falsa(db, a, h)
    assert _pasa(db, aparato)[1] == estado


def test_si_es_mucho_mas_intenso_avisa_aunque_sea_falsa_alarma(db, aparato):
    a, _ = _pasa(db, aparato, n=6)       # 5 sospechosas
    _responde_falsa(db, a, 0)
    assert _pasa(db, aparato, n=11)[1] == "silenciada"      # 10: el doble justo
    b, estado = _pasa(db, aparato, n=12)
    assert estado == "nueva" and b.alert_metadata["falsas_antes"] == {"veces": 1, "mas_intenso": True}
    assert incidentes.silencio_de(db, a) and not incidentes.silencio_de(db, b)


def test_decir_que_fue_un_ataque_borra_la_confianza(db, aparato):
    for h, respuesta in ((30, "false_alarm"), (20, "false_alarm"), (10, "attack"), (1.5, "false_alarm")):
        a = AlertService(db).create_alert(aparato.id, "malicious_traffic", "x", "", metadata=_meta())
        a.created_at = datetime.utcnow() - timedelta(hours=h)
        incidentes.responder(a, respuesta)
        a.status = AlertStatus.RESOLVED if respuesta == "attack" else a.status
        a.verdict_at = datetime.utcnow() - timedelta(hours=h)
        db.flush()
    assert _pasa(db, aparato)[1] == "nueva"      # vuelve a ser la primera: 1 hora


def test_se_puede_no_silenciar_nunca(db, aparato, monkeypatch):
    monkeypatch.setattr(settings, "false_alarm_quiet_hours", 0)
    a, _ = _pasa(db, aparato)
    incidentes.responder(a, "false_alarm")
    db.flush()
    assert _pasa(db, aparato)[1] == "nueva"


def test_cambiar_de_idea_la_reabre(db, aparato, api):
    a, _ = _pasa(db, aparato)
    db.commit()
    for respuesta, abierta in (("false_alarm", False), ("attack", True), ("false_alarm", False), ("unsure", True)):
        assert api.post(f"/api/alerts/{a.id}/verdict", json={"verdict": respuesta}).status_code == 200
        db.refresh(a)
        assert (a.status in incidentes.ABIERTAS, a.resolved, a.verdict) == (abierta, not abierta, respuesta)
    assert db.query(SecurityEvent).filter_by(event_type="respuesta_alerta").count() == 4
    api.post(f"/api/alerts/{a.id}/resolve", json={})
    api.post(f"/api/alerts/{a.id}/verdict", json={"verdict": "attack"})
    db.refresh(a)
    assert a.status == AlertStatus.RESOLVED     # decir qué fue no reabre lo ya resuelto


def test_las_fallas_no_se_juzgan_aqui(db, aparato, api):
    v = Alert(device_id=aparato.id, alert_type=AlertType.VULNERABILITY_FOUND, severity=AlertSeverity.HIGH, title="x")
    db.add(v)
    db.commit()
    assert api.post(f"/api/alerts/{v.id}/verdict", json={"verdict": "false_alarm"}).status_code == 400
    assert api.post(f"/api/alerts/{v.id}/verdict", json={"verdict": "otra"}).status_code == 422
    assert api.post("/api/alerts/999/verdict", json={"verdict": "attack"}).status_code == 404


def test_un_incidente_largo_sigue_en_la_lista(db, aparato, api):
    a, _ = _pasa(db, aparato)
    a.created_at, a.last_seen, a.occurrences = datetime.utcnow() - timedelta(days=60), datetime.utcnow(), 9
    db.commit()
    x = api.get("/api/alerts/?days=30").json()["alerts"][0]
    assert x["ongoing"] and x["occurrences"] == 9 and x["can_judge"]


def _viejos(db, d):
    hace = lambda n: datetime.utcnow() - timedelta(days=n)
    for n in (89, 91):
        db.add(TrafficAnalysis(device_id=d.id, timestamp=hace(n)))
    for n in (364, 366):
        db.add(SecurityEvent(event_type=f"h{n}", timestamp=hace(n)))
    for titulo, estado, dias in (("cerrada", AlertStatus.RESOLVED, 366), ("falsa", AlertStatus.FALSE_POSITIVE, 366),
                                 ("reciente", AlertStatus.RESOLVED, 364), ("abierta", AlertStatus.ACTIVE, None)):
        a = Alert(device_id=d.id, alert_type=AlertType.MALICIOUS_TRAFFIC, severity=AlertSeverity.HIGH, title=titulo,
                  status=estado, created_at=hace(900), resolved_at=dias and hace(dias))
        db.add(a)
        db.flush()
        db.add(Notification(notification_type=NotificationType.IN_APP, title=titulo, message="m", recipient="r", alert_id=a.id))
    db.commit()


def test_borra_lo_antiguo_y_nada_mas(db, aparato):
    _viejos(db, aparato)
    assert borrar_antiguos(db) == {"tráfico": 1, "alertas": 2, "historial": 1}
    assert {a.title for a in db.query(Alert)} == {n.title for n in db.query(Notification)} == {"reciente", "abierta"}
    assert db.query(TrafficAnalysis).count() == 1 and db.query(Device).count() == 1
    assert {e.event_type for e in db.query(SecurityEvent)} == {"h364", "datos_antiguos_borrados"}
    assert not any(borrar_antiguos(db).values())      # sin nada que borrar no llena el historial
    assert db.query(SecurityEvent).count() == 2


def test_cero_es_no_borrar_nunca(db, aparato, monkeypatch):
    monkeypatch.setattr(settings, "retention_traffic_days", 0)
    monkeypatch.setattr(settings, "retention_history_days", 0)
    _viejos(db, aparato)
    assert not any(borrar_antiguos(db).values()) and db.query(Alert).count() == 4


def test_plazos_acordados():
    campos = type(settings).model_fields
    assert (campos["retention_traffic_days"].default, campos["retention_history_days"].default) == (90, 365)

"""Con el correo o Telegram desactivados, el aviso queda registrado como NO enviado.

Antes (hasta 2026-12-11) el servicio lo marcaba como "sent" aunque no saliera de la
plataforma, y el panel mostraba "Enviada".
"""
from types import SimpleNamespace

import pytest

from app.config import settings
from app.models.alert import Alert, AlertSeverity
from app.models.device import Device
from app.models.notification import Notification, NotificationStatus, NotificationType
from app.services.notification_service import NotificationService


@pytest.fixture
def alerta(db):
    dev = Device(hostname="camara-prueba", ip_address="192.168.1.30", mac_address="aa:bb:cc:dd:ee:01")
    db.add(dev); db.commit(); db.refresh(dev)
    a = Alert(device_id=dev.id, alert_type="malicious_traffic", title="Actividad sospechosa: 2 de 2 conexiones",
              description="prueba", severity=AlertSeverity.HIGH)
    db.add(a); db.commit(); db.refresh(a)
    return a


def test_canales_desactivados_quedan_como_no_enviada(db, alerta, monkeypatch):
    monkeypatch.setattr(settings, "notification_send_on_alert", True)
    monkeypatch.setattr(settings, "smtp_enabled", False)
    monkeypatch.setattr(settings, "telegram_enabled", False)
    res = NotificationService(db).notify_alert(alerta)
    assert res == {"email": False, "telegram": False}
    notifs = db.query(Notification).filter(Notification.alert_id == alerta.id).all()
    assert {n.notification_type for n in notifs} == {NotificationType.EMAIL, NotificationType.TELEGRAM}
    for n in notifs:
        assert n.status == NotificationStatus.NOT_SENT
        assert n.sent_at is None
        assert "desactivado" in n.error_message


def test_canal_activo_se_envia_y_queda_como_enviada(db, alerta, monkeypatch):
    monkeypatch.setattr(settings, "smtp_enabled", True)
    svc = NotificationService(db)
    monkeypatch.setattr(svc, "_send_email", lambda n: True)
    n = svc.create_notification_from_alert(alerta, notification_type=NotificationType.EMAIL,
                                           recipient="usuario@ejemplo.com")
    assert svc.send_notification(n.id) is True
    db.refresh(n)
    assert n.status == NotificationStatus.SENT and n.sent_at is not None


def test_estado_no_enviada_en_el_panel():
    from pathlib import Path
    js = (Path(__file__).resolve().parents[2] / "frontend/js/notifications.js").read_text(encoding="utf-8")
    assert "not_sent:" in js and "No enviada" in js

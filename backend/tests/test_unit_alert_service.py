"""
Unit tests for AlertService.
Tests enum resolution, alert creation, status transitions, and statistics.
"""
import pytest
from datetime import datetime, timedelta

from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.services.alert_service import AlertService


class TestAlertServiceEnumResolution:
    """Test _resolve_alert_type and _resolve_severity helpers."""

    def test_resolve_alert_type_from_enum(self):
        result = AlertService._resolve_alert_type(AlertType.MALICIOUS_TRAFFIC)
        assert result == AlertType.MALICIOUS_TRAFFIC

    def test_resolve_alert_type_from_string_value(self):
        result = AlertService._resolve_alert_type("malicious_traffic")
        assert result == AlertType.MALICIOUS_TRAFFIC

    def test_resolve_alert_type_from_upper_string(self):
        result = AlertService._resolve_alert_type("MALICIOUS_TRAFFIC")
        assert result == AlertType.MALICIOUS_TRAFFIC

    def test_resolve_alert_type_unknown_returns_default(self):
        result = AlertService._resolve_alert_type("nonexistent_type")
        assert result == AlertType.SUSPICIOUS_BEHAVIOR

    def test_resolve_severity_from_enum(self):
        result = AlertService._resolve_severity(AlertSeverity.CRITICAL)
        assert result == AlertSeverity.CRITICAL

    def test_resolve_severity_from_string(self):
        result = AlertService._resolve_severity("high")
        assert result == AlertSeverity.HIGH

    def test_resolve_severity_unknown_returns_medium(self):
        result = AlertService._resolve_severity("unknown_severity")
        assert result == AlertSeverity.MEDIUM


class TestAlertServiceCreateAlert:
    """Test create_alert method."""

    def test_create_alert_with_string_type(self, db, make_device):
        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type="malicious_traffic",
            title="Test Alert",
            description="Test",
        )
        assert alert.id is not None
        assert alert.alert_type == AlertType.MALICIOUS_TRAFFIC
        assert alert.status == AlertStatus.ACTIVE

    def test_create_alert_with_enum_type(self, db, make_device):
        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type=AlertType.VULNERABILITY_FOUND,
            title="Vuln found",
            description="CVE test",
        )
        assert alert.alert_type == AlertType.VULNERABILITY_FOUND

    def test_create_alert_assigns_severity(self, db, make_device):
        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type="device_compromised",
            title="Compromised",
            description="Test",
        )
        # device_compromised should get CRITICAL severity
        assert alert.severity == AlertSeverity.CRITICAL

    def test_create_alert_with_metadata(self, db, make_device):
        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type="anomaly_detected",
            title="Anomaly",
            description="Test",
            metadata={"confidence": 0.85},
        )
        assert alert.alert_metadata is not None
        assert alert.alert_metadata.get("confidence") == 0.85


class TestAlertServiceStatusUpdate:
    """Test update_alert_status method."""

    def test_acknowledge_alert(self, db, make_alert):
        alert = make_alert(status=AlertStatus.ACTIVE)
        service = AlertService(db)
        updated = service.update_alert_status(alert.id, "acknowledged")
        assert updated.status == AlertStatus.ACKNOWLEDGED

    def test_resolve_alert(self, db, make_alert):
        alert = make_alert(status=AlertStatus.ACTIVE)
        service = AlertService(db)
        updated = service.update_alert_status(alert.id, "resolved")
        assert updated.status == AlertStatus.RESOLVED
        assert updated.resolved is True

    def test_false_positive_alert(self, db, make_alert):
        alert = make_alert(status=AlertStatus.ACTIVE)
        service = AlertService(db)
        updated = service.update_alert_status(alert.id, "false_positive")
        assert updated.status == AlertStatus.FALSE_POSITIVE
        assert updated.resolved is True


class TestAlertServiceQueries:
    """Test query methods."""

    def test_get_alert_by_id(self, db, make_alert):
        alert = make_alert()
        service = AlertService(db)
        found = service.get_alert_by_id(alert.id)
        assert found is not None
        assert found.id == alert.id

    def test_get_alert_by_id_not_found(self, db):
        service = AlertService(db)
        found = service.get_alert_by_id(99999)
        assert found is None

    def test_get_active_alerts(self, db, make_device, make_alert):
        device = make_device()
        make_alert(device=device, status=AlertStatus.ACTIVE)
        make_alert(device=device, status=AlertStatus.ACTIVE)
        make_alert(device=device, status=AlertStatus.RESOLVED)
        service = AlertService(db)
        active = service.get_active_alerts(device_id=device.id)
        assert len(active) == 2

    def test_get_alerts_by_severity(self, db, make_device, make_alert):
        device = make_device()
        make_alert(device=device, severity=AlertSeverity.CRITICAL)
        make_alert(device=device, severity=AlertSeverity.CRITICAL)
        make_alert(device=device, severity=AlertSeverity.LOW)
        service = AlertService(db)
        critical = service.get_alerts_by_severity(AlertSeverity.CRITICAL)
        assert len(critical) >= 2

    def test_get_alerts_by_type(self, db, make_device, make_alert):
        device = make_device()
        make_alert(device=device, alert_type=AlertType.MALICIOUS_TRAFFIC)
        make_alert(device=device, alert_type=AlertType.ANOMALY_DETECTED)
        service = AlertService(db)
        traffic_alerts = service.get_alerts_by_type(AlertType.MALICIOUS_TRAFFIC)
        assert len(traffic_alerts) >= 1
        for a in traffic_alerts:
            assert a.alert_type == AlertType.MALICIOUS_TRAFFIC


class TestAlertServiceStatistics:
    """Test get_alert_statistics."""

    def test_statistics_structure(self, db, make_alert):
        make_alert()
        service = AlertService(db)
        stats = service.get_alert_statistics(days=30)
        assert "total_alerts" in stats
        assert "by_severity" in stats
        assert "by_status" in stats
        assert "by_type" in stats
        assert stats["total_alerts"] >= 1

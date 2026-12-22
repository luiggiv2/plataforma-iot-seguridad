"""
Unit tests for ORM models: Device, Alert, Vulnerability, Recommendation, TrafficAnalysis.
"""
import pytest
from datetime import datetime

from app.models.device import Device, DeviceStatus
from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.models.vulnerability import Vulnerability
from app.models.recommendation import Recommendation
from app.models.traffic_analysis import TrafficAnalysis


# ── Device Model ───────────────────────────────────────────────

class TestDeviceModel:
    def test_create_device(self, db, make_device):
        device = make_device(hostname="my-camera")
        assert device.id is not None
        assert device.hostname == "my-camera"
        assert device.status == DeviceStatus.ACTIVE

    def test_device_status_enum(self):
        assert DeviceStatus.ACTIVE.value == "active"
        assert DeviceStatus.BLOCKED.value == "blocked"
        assert DeviceStatus.QUARANTINED.value == "quarantined"

    def test_device_to_dict(self, db, make_device):
        device = make_device()
        d = device.to_dict()
        assert d["hostname"] == device.hostname
        assert d["mac_address"] == device.mac_address
        assert "id" in d


# ── Alert Model ────────────────────────────────────────────────

class TestAlertModel:
    def test_create_alert(self, db, make_alert):
        alert = make_alert(title="DDoS detected")
        assert alert.id is not None
        assert alert.title == "DDoS detected"
        assert alert.status == AlertStatus.ACTIVE

    def test_alert_type_enum_values(self):
        assert AlertType.MALICIOUS_TRAFFIC.value == "malicious_traffic"
        assert AlertType.VULNERABILITY_FOUND.value == "vulnerability_found"
        assert AlertType.ANOMALY_DETECTED.value == "anomaly_detected"
        assert AlertType.DEVICE_COMPROMISED.value == "device_compromised"
        assert AlertType.SUSPICIOUS_BEHAVIOR.value == "suspicious_behavior"
        assert AlertType.POLICY_VIOLATION.value == "policy_violation"

    def test_alert_severity_enum_values(self):
        assert AlertSeverity.CRITICAL.value == "critical"
        assert AlertSeverity.HIGH.value == "high"
        assert AlertSeverity.MEDIUM.value == "medium"
        assert AlertSeverity.LOW.value == "low"

    def test_alert_status_enum_values(self):
        assert AlertStatus.ACTIVE.value == "active"
        assert AlertStatus.ACKNOWLEDGED.value == "acknowledged"
        assert AlertStatus.RESOLVED.value == "resolved"
        assert AlertStatus.FALSE_POSITIVE.value == "false_positive"

    def test_alert_to_dict(self, db, make_alert):
        alert = make_alert()
        d = alert.to_dict()
        assert "id" in d
        assert "alert_type" in d
        assert "severity" in d


# ── Vulnerability Model ────────────────────────────────────────

class TestVulnerabilityModel:
    def test_create_vulnerability(self, db, make_vulnerability):
        vuln = make_vulnerability(cve_id="CVE-2024-9999", severity="critical", cvss_score=9.8)
        assert vuln.id is not None
        assert vuln.cve_id == "CVE-2024-9999"
        assert vuln.severity == "critical"
        assert vuln.cvss_score == 9.8

    def test_severity_score_property(self, db, make_vulnerability):
        critical = make_vulnerability(severity="CRITICAL")
        high = make_vulnerability(severity="HIGH")
        low = make_vulnerability(severity="LOW")
        assert critical.severity_score == 4
        assert high.severity_score == 3
        assert low.severity_score == 1

    def test_cwe_ids_json(self, db):
        vuln = Vulnerability(
            cve_id="CVE-2024-5555",
            severity="medium",
            cvss_score=5.0,
            cwe_ids=["CWE-79", "CWE-89"],
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
        )
        db.add(vuln)
        db.flush()
        fetched = db.query(Vulnerability).filter_by(cve_id="CVE-2024-5555").first()
        assert fetched.cwe_ids == ["CWE-79", "CWE-89"]

    def test_to_dict(self, db, make_vulnerability):
        vuln = make_vulnerability()
        d = vuln.to_dict()
        assert d["cve_id"] == vuln.cve_id
        assert "cvss_score" in d
        assert "published_date" in d


# ── TrafficAnalysis Model ──────────────────────────────────────

class TestTrafficAnalysisModel:
    def test_is_malicious_property(self, db, make_device):
        device = make_device()
        ta = TrafficAnalysis(
            device_id=device.id,
            classification="malicious",
            prediction_confidence=0.95,
        )
        db.add(ta)
        db.flush()
        assert ta.is_malicious is True

    def test_is_suspicious_property(self, db, make_device):
        device = make_device()
        ta = TrafficAnalysis(
            device_id=device.id,
            classification="suspicious",
            prediction_confidence=0.7,
        )
        db.add(ta)
        db.flush()
        assert ta.is_suspicious is True
        assert ta.is_malicious is False

    def test_benign_not_malicious(self, db, make_device):
        device = make_device()
        ta = TrafficAnalysis(
            device_id=device.id,
            classification="benign",
            prediction_confidence=0.99,
        )
        db.add(ta)
        db.flush()
        assert ta.is_malicious is False
        assert ta.is_suspicious is False


# ── Recommendation Model ───────────────────────────────────────

class TestRecommendationModel:
    def test_create_recommendation(self, db, make_alert):
        alert = make_alert()
        rec = Recommendation(
            alert_id=alert.id,
            device_id=alert.device_id,
            recommendation_type="patch_management",
            priority=1,
            title="Update firmware",
            description="Apply latest patch",
            action_items=[{"step": 1, "action": "Download"}],
            references=[],
            status="pending",
        )
        db.add(rec)
        db.flush()
        assert rec.id is not None
        assert rec.status == "pending"
        assert rec.applied is False

    def test_to_dict_includes_new_fields(self, db, make_alert):
        alert = make_alert()
        rec = Recommendation(
            alert_id=alert.id,
            device_id=alert.device_id,
            recommendation_type="test",
            priority=3,
            title="Test rec",
            status="pending",
            rec_metadata={"key": "value"},
            completed_at=datetime.utcnow(),
        )
        db.add(rec)
        db.flush()
        d = rec.to_dict()
        assert d["rec_metadata"] == {"key": "value"}
        assert d["completed_at"] is not None

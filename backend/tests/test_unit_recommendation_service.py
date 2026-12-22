"""
Unit tests for RecommendationService.
Tests the newly added methods: get_recommendation_by_id,
generate_recommendations_from_alert, get_recommendations_by_type.
"""
import pytest
from datetime import datetime

from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.models.recommendation import Recommendation
from app.services.recommendation_service import RecommendationService


class TestGetRecommendationById:
    """Test get_recommendation_by_id method."""

    def test_find_existing(self, db, make_alert):
        alert = make_alert()
        rec = Recommendation(
            alert_id=alert.id,
            device_id=alert.device_id,
            recommendation_type="patch_management",
            priority=1,
            title="Test recommendation",
            status="pending",
        )
        db.add(rec)
        db.flush()

        service = RecommendationService(db)
        found = service.get_recommendation_by_id(rec.id)
        assert found is not None
        assert found.id == rec.id

    def test_not_found(self, db):
        service = RecommendationService(db)
        found = service.get_recommendation_by_id(99999)
        assert found is None


class TestGenerateRecommendationForAlert:
    """Test generate_recommendation_for_alert and generate_recommendations_from_alert."""

    def test_generate_for_malicious_traffic(self, db, make_alert):
        alert = make_alert(alert_type=AlertType.MALICIOUS_TRAFFIC, severity=AlertSeverity.CRITICAL)
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)
        assert rec is not None
        assert rec.recommendation_type == "network_isolation"
        assert rec.priority == 1
        assert len(rec.action_items) > 0

    def test_generate_for_vulnerability_found(self, db, make_alert):
        alert = make_alert(alert_type=AlertType.VULNERABILITY_FOUND, severity=AlertSeverity.HIGH)
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)
        assert rec.recommendation_type == "patch_management"

    def test_generate_for_anomaly(self, db, make_alert):
        alert = make_alert(alert_type=AlertType.ANOMALY_DETECTED, severity=AlertSeverity.MEDIUM)
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)
        assert rec.recommendation_type == "monitoring_enhancement"

    def test_generate_for_device_compromised(self, db, make_alert):
        alert = make_alert(alert_type=AlertType.DEVICE_COMPROMISED, severity=AlertSeverity.CRITICAL)
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)
        assert rec.recommendation_type == "incident_response"
        assert rec.priority == 1

    def test_generate_raises_for_nonexistent_alert(self, db):
        service = RecommendationService(db)
        with pytest.raises(ValueError, match="no encontrada"):
            service.generate_recommendation_for_alert(99999)

    def test_generate_recommendations_from_alert_returns_list(self, db, make_alert):
        alert = make_alert(alert_type=AlertType.MALICIOUS_TRAFFIC)
        service = RecommendationService(db)
        result = service.generate_recommendations_from_alert(alert.id)
        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0].recommendation_type == "network_isolation"


class TestGetRecommendationsByType:
    """Test get_recommendations_by_type method."""

    def test_filter_by_type(self, db, make_alert):
        alert1 = make_alert(alert_type=AlertType.MALICIOUS_TRAFFIC)
        alert2 = make_alert(alert_type=AlertType.VULNERABILITY_FOUND)
        service = RecommendationService(db)
        service.generate_recommendation_for_alert(alert1.id)
        service.generate_recommendation_for_alert(alert2.id)

        net_recs = service.get_recommendations_by_type("network_isolation")
        assert len(net_recs) >= 1
        for r in net_recs:
            assert r.recommendation_type == "network_isolation"

    def test_empty_for_nonexistent_type(self, db):
        service = RecommendationService(db)
        result = service.get_recommendations_by_type("nonexistent_type")
        assert result == []


class TestUpdateRecommendationStatus:
    """Test update_recommendation_status method."""

    def test_complete_recommendation(self, db, make_alert):
        alert = make_alert()
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)

        updated = service.update_recommendation_status(rec.id, "completed", applied=True)
        assert updated.status == "completed"
        assert updated.applied is True
        assert updated.applied_at is not None

    def test_dismiss_recommendation(self, db, make_alert):
        alert = make_alert()
        service = RecommendationService(db)
        rec = service.generate_recommendation_for_alert(alert.id)

        updated = service.update_recommendation_status(rec.id, "dismissed")
        assert updated.status == "dismissed"

    def test_update_nonexistent_returns_none(self, db):
        service = RecommendationService(db)
        result = service.update_recommendation_status(99999, "completed")
        assert result is None


class TestRecommendationQueries:
    """Test get_recommendations and get_pending_recommendations."""

    def test_get_recommendations_by_device(self, db, make_device, make_alert):
        device = make_device()
        alert = make_alert(device=device)
        service = RecommendationService(db)
        service.generate_recommendation_for_alert(alert.id)

        recs = service.get_recommendations(device_id=device.id)
        assert len(recs) >= 1
        for r in recs:
            assert r.device_id == device.id

    def test_get_pending_recommendations(self, db, make_alert):
        alert = make_alert()
        service = RecommendationService(db)
        service.generate_recommendation_for_alert(alert.id)

        pending = service.get_pending_recommendations()
        assert len(pending) >= 1
        for r in pending:
            assert r.status == "pending"

    def test_get_recommendation_statistics(self, db, make_alert):
        alert = make_alert()
        service = RecommendationService(db)
        service.generate_recommendation_for_alert(alert.id)

        stats = service.get_recommendation_statistics(days=30)
        assert stats["total_recommendations"] >= 1
        assert "by_status" in stats
        assert "by_priority" in stats
        assert "application_rate" in stats

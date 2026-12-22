"""
Unit tests for the traffic analysis API and pipeline.

Tests cover:
- TwoLevelPredictor with mocked ML models
- POST /api/traffic/analyze endpoint
- POST /api/traffic/analyze-batch endpoint
- GET /api/traffic/model-info endpoint
- GET /api/traffic/architecture endpoint
- Auto-recommendation generation on alert creation
"""

import pytest
import numpy as np
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.models.recommendation import Recommendation
from app.services.alert_service import AlertService


# ── Helper: predictor v4-c con motor simulado ──────────────────
# El motor simulado (tests/v4_helpers.FakeEngine) sustituye a PredictorV4; el
# contrato de entrada real (68 columnas del extractor v4) se ejercita igual.

from tests.v4_helpers import SCHEMA, SPEC, V4_FLOW, make_predictor


def _make_mock_predictor(is_malicious=False, attack_type=None):
    """TwoLevelPredictor v4-c cuyo veredicto se controla: todo malicioso o todo benigno."""
    return make_predictor([is_malicious], family=attack_type or "DoS_DDoS")


SAMPLE_FEATURES = dict(V4_FLOW)


# ── TwoLevelPredictor unit tests ────────────────────────────────

class TestTwoLevelPredictor:
    """Test the TwoLevelPredictor class with mocked models."""

    def test_predict_single_benign(self):
        predictor = _make_mock_predictor(is_malicious=False)
        result = predictor.predict_single(SAMPLE_FEATURES, SCHEMA)

        assert result["is_malicious"] is False
        assert result["is_anomaly"] is False
        assert result["attack_type"] is None
        assert result["confidence"] > 0
        assert "l1_random_forest" in result["predictions"]
        assert "l1_lightgbm" in result["predictions"]

    def test_predict_single_malicious(self):
        predictor = _make_mock_predictor(is_malicious=True, attack_type="DoS_DDoS")
        result = predictor.predict_single(SAMPLE_FEATURES, SCHEMA)

        assert result["is_malicious"] is True
        assert result["is_anomaly"] is True
        assert result["attack_type"] == "DoS_DDoS"
        assert result["confidence"] > 0
        assert "l2_random_forest" not in result["predictions"]   # v4-c: L2 solo LightGBM
        assert result["predictions"]["l2_lightgbm"]["label"] == "DoS_DDoS"
        assert result["model_version"] == "v4c_final_20261130"

    def test_predict_batch(self):
        """predict_batch devuelve (results, contract_summary) atómicamente."""
        predictor = _make_mock_predictor(is_malicious=False)
        results, summary = predictor.predict_batch(
            [SAMPLE_FEATURES, SAMPLE_FEATURES], SCHEMA
        )

        assert len(results) == 2
        for r in results:
            assert "is_malicious" in r
            assert "predictions" in r
        assert summary["n_flows"] == 2

    def test_get_model_info(self):
        predictor = _make_mock_predictor(is_malicious=False)
        info = predictor.get_model_info()

        assert info["architecture"] == "Clasificación jerárquica de dos niveles (v4-c)"
        assert "level1_binary" in info["levels"]
        assert "level2_detailed" in info["levels"]
        assert info["levels"]["level1_binary"]["classes"] == ["Benign", "Malicious"]
        assert len(info["levels"]["level2_detailed"]["classes"]) == 8
        assert info["total_features"] == 76
        assert info["levels"]["level2_detailed"]["classes"][-1] == "Ataque desconocido"

    def test_get_feature_names(self):
        predictor = _make_mock_predictor(is_malicious=False)
        features = predictor.get_feature_names()
        assert features == list(SPEC.model_features) and len(features) == 76

    def test_predict_partial_features_now_rejected(self):
        """
        Fase 4B2: un vector parcial ya NO se rellena con ceros en silencio.

        Antes esta prueba comprobaba justo lo contrario: enviar {"feat1": 5.0}
        producía una predicción sobre features inventadas a 0. Ese relleno
        silencioso es lo que el contrato elimina.
        """
        from app.services.feature_contract import FeatureContractError

        predictor = _make_mock_predictor(is_malicious=False)
        with pytest.raises(FeatureContractError) as exc:
            predictor.predict_single({"Protocol": 6.0}, SCHEMA)
        assert exc.value.missing


# ── API endpoint tests ───────────────────────────────────────────

@pytest.fixture
def client(db):
    """Create a TestClient with overridden DB and predictor dependencies."""
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor, get_predictor_or_none

    def override_get_db():
        yield db

    mock_predictor = _make_mock_predictor(is_malicious=False)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: mock_predictor
    # Fase 8B.3: los endpoints de estado usan la dependencia tolerante.
    app.dependency_overrides[get_predictor_or_none] = lambda: mock_predictor

    yield TestClient(app)

    app.dependency_overrides.clear()


@pytest.fixture
def client_malicious(db):
    """TestClient where the predictor always returns malicious."""
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor, get_predictor_or_none

    def override_get_db():
        yield db

    mock_predictor = _make_mock_predictor(is_malicious=True, attack_type="DoS_DDoS")

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: mock_predictor
    # Fase 8B.3: los endpoints de estado usan la dependencia tolerante.
    app.dependency_overrides[get_predictor_or_none] = lambda: mock_predictor

    yield TestClient(app)

    app.dependency_overrides.clear()


class TestAnalyzeEndpoint:
    """Test POST /api/traffic/analyze."""

    def test_analyze_benign_flow(self, client):
        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["result"]["is_malicious"] is False
        assert data["alert"] is None

    def test_analyze_malicious_flow_creates_alert(self, client_malicious, make_device):
        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["result"]["is_malicious"] is True
        assert data["result"]["attack_type"] == "DoS_DDoS"
        assert data["alert"] is not None
        assert data["alert"]["alert_id"] is not None

    def test_analyze_malicious_without_device_no_alert(self, client_malicious):
        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["result"]["is_malicious"] is True
        assert data["alert"] is None  # No device_id, no alert

    def test_analyze_with_optional_fields(self, client):
        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "source_ip": "192.168.1.10",
            "destination_ip": "10.0.0.1",
        })
        assert resp.status_code == 200

    def test_analyze_empty_features_is_rejected(self, client):
        """Regresión: `{}` devolvía 200 con una predicción sobre 87 ceros."""
        resp = client.post("/api/traffic/analyze", json={"features": {}, "feature_schema_version": SCHEMA})
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert detail["error"] == "feature_contract_violation"
        assert detail["required_schema"] == "cicflow_base_v3"
        assert detail["missing_features"]


    def test_analyze_without_schema_version_is_rejected(self, client):
        """v4-c solo acepta la salida del extractor v4 declarada como cicflow_base_v3."""
        resp = client.post("/api/traffic/analyze", json={"features": SAMPLE_FEATURES})
        assert resp.status_code == 422
        assert resp.json()["detail"]["supported_schemas"] == ["cicflow_base_v3"]


class TestAnalyzeBatchEndpoint:
    """Test POST /api/traffic/analyze-batch."""

    def test_batch_analyze(self, client):
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert data["summary"]["benign_count"] == 3
        assert data["summary"]["malicious_count"] == 0

    def test_batch_empty_list(self, client):
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [],
        })
        assert resp.status_code == 400

    def test_batch_malicious(self, client_malicious, make_device):
        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["summary"]["malicious_count"] == 2
        assert data["alert"] is not None


class TestModelInfoEndpoint:
    """Test GET /api/traffic/model-info."""

    def test_model_info_returns_structure(self, client):
        resp = client.get("/api/traffic/model-info")
        assert resp.status_code == 200
        data = resp.json()
        assert data["architecture"] == "Clasificación jerárquica de dos niveles (v4-c)"
        assert "level1_binary" in data["levels"]
        assert "level2_detailed" in data["levels"]
        assert "feature_names" in data


class TestArchitectureEndpoint:
    """Test GET /api/traffic/architecture."""

    def test_architecture_returns_complete_pipeline(self, client):
        resp = client.get("/api/traffic/architecture")
        assert resp.status_code == 200
        data = resp.json()
        assert "pipeline" in data
        assert "ml_components" in data
        assert "vulnerability_management" in data
        assert "decision_automation" in data
        assert len(data["pipeline"]["stages"]) == 7


# ── Auto-recommendation on alert creation ────────────────────────

class TestAutoRecommendationOnAlert:
    """Test that creating an alert auto-generates recommendations."""

    @patch("app.services.alert_service.settings")
    def test_alert_creates_recommendation_when_enabled(self, mock_settings, db, make_device):
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type="malicious_traffic",
            title="Test ML alert",
            description="Auto-rec test",
        )

        assert alert.id is not None

        # Check that a recommendation was generated
        recs = db.query(Recommendation).filter(
            Recommendation.alert_id == alert.id
        ).all()
        assert len(recs) >= 1

    @patch("app.services.alert_service.settings")
    def test_alert_no_recommendation_when_disabled(self, mock_settings, db, make_device):
        mock_settings.auto_generate_recommendations = False
        mock_settings.notification_send_on_alert = False

        device = make_device()
        service = AlertService(db)
        alert = service.create_alert(
            device_id=device.id,
            alert_type="malicious_traffic",
            title="No rec test",
            description="Should not generate rec",
        )

        assert alert.id is not None

        recs = db.query(Recommendation).filter(
            Recommendation.alert_id == alert.id
        ).all()
        assert len(recs) == 0

    @patch("app.services.alert_service.settings")
    def test_recommendation_failure_does_not_block_alert(self, mock_settings, db, make_device):
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        service = AlertService(db)

        # Patch RecommendationService at the import location to raise an error
        with patch(
            "app.services.recommendation_service.RecommendationService.generate_recommendations_from_alert",
            side_effect=Exception("recommendation error"),
        ):
            alert = service.create_alert(
                device_id=device.id,
                alert_type="anomaly_detected",
                title="Rec failure test",
                description="Should still create alert",
            )

        # Alert should still be created despite recommendation failure
        assert alert.id is not None
        assert alert.status == AlertStatus.ACTIVE


# ── Persistence & new endpoint tests (Objetivo 3) ────────────────

class TestAnalyzePersistence:
    """Test that analyze endpoints persist predictions to traffic_analysis table."""

    def test_analyze_persists_to_database(self, client, db):
        """POST /analyze should save a record in the traffic_analysis table."""
        from app.models.traffic_analysis import TrafficAnalysis

        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "source_ip": "192.168.1.50",
            "destination_ip": "10.0.0.1",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["analysis_id"] is not None

        # Verify record in DB
        record = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == data["analysis_id"]
        ).first()
        assert record is not None
        assert record.classification == "benign"
        assert record.source_ip == "192.168.1.50"
        assert record.model_version == "v4c_final_20261130"

    def test_batch_analyze_persists_summary(self, client, db):
        """POST /analyze-batch should save a summary record in the traffic_analysis table."""
        from app.models.traffic_analysis import TrafficAnalysis

        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["analysis_id"] is not None

        # Verify summary record
        record = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == data["analysis_id"]
        ).first()
        assert record is not None
        assert record.packet_count == 3
        assert record.model_version == "v4c_final_20261130"
        assert record.analysis_metadata is not None
        assert record.analysis_metadata.get("batch") is True

    def test_malicious_updates_device_risk_score(self, client_malicious, db, make_device):
        """After malicious detection with device_id, device risk_score should be recalculated."""
        from app.models.device import Device

        device = make_device()
        original_score = device.risk_score

        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["result"]["is_malicious"] is True
        assert data["alert"] is not None

        # Refresh device from DB
        db.refresh(device)
        # risk_score should have been recalculated (may differ from original)
        # The key assertion is that it ran without error and the device still exists
        assert device.id is not None
        assert device.risk_score is not None


class TestHistoryEndpoint:
    """Test GET /api/traffic/history."""

    def test_history_endpoint_returns_records(self, client, db):
        """GET /history should return records after analyze persists them."""
        # Create a record via analyze
        client.post("/api/traffic/analyze", json={"features": SAMPLE_FEATURES, "feature_schema_version": SCHEMA})

        resp = client.get("/api/traffic/history")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 1
        assert len(data["records"]) >= 1
        assert "classification" in data["records"][0]

    def test_history_filter_by_classification(self, client, db):
        """GET /history?classification=malicious should filter correctly."""
        # Create a benign record
        client.post("/api/traffic/analyze", json={"features": SAMPLE_FEATURES, "feature_schema_version": SCHEMA})

        # Filter by malicious — should not include the benign record
        resp = client.get("/api/traffic/history?classification=malicious")
        assert resp.status_code == 200
        data = resp.json()
        # All returned records should be malicious (if any)
        for rec in data["records"]:
            assert rec["classification"] == "malicious"


class TestHealthEndpoint:
    """Test GET /api/traffic/health."""

    def test_health_endpoint(self, client):
        """GET /health should return ML model status."""
        resp = client.get("/api/traffic/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["models_loaded"] is True
        assert "random_forest" in data["l1_models"]
        assert "lightgbm" in data["l1_models"]
        assert data["l2_models"] == ["lightgbm"]
        assert data["total_features"] == 76
        assert "total_predictions" in data

    def test_ml_models_loaded_flag(self):
        """Verify that mock predictor._loaded is True after construction."""
        predictor = _make_mock_predictor(is_malicious=False)
        assert predictor._loaded is True
        assert predictor.engine is not None
        assert predictor.engine.spec.model_features == SPEC.model_features


# ── generate_alert flag tests ──────────────────────────────────────

class TestGenerateAlertFlag:
    """Test that generate_alert=False suppresses alert creation in batch."""

    def test_batch_generate_alert_false_no_alert(self, client_malicious, make_device):
        """Sending generate_alert=False should not create an alert even with malicious flows."""
        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
            "generate_alert": False,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["summary"]["malicious_count"] == 2
        assert data["alert"] is None
        assert data["alert_suppressed"] is None

    def test_batch_generate_alert_true_creates_alert(self, client_malicious, make_device):
        """Sending generate_alert=True (default) should create an alert."""
        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
            "generate_alert": True,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["summary"]["malicious_count"] == 2
        assert data["alert"] is not None

    def test_batch_default_generates_alert(self, client_malicious, make_device):
        """Omitting generate_alert should default to True and create an alert."""
        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["alert"] is not None


# ── Classification Review tests ────────────────────────────────────

class TestClassificationReview:
    """Test the classification review flagging and endpoints."""

    def test_benign_batch_creates_no_reviews(self, client, db):
        """Batch benigno confiado: review_count == 0 y ninguna fila."""
        from app.models.classification_review import ClassificationReview

        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["review_count"] == 0
        assert db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == data["analysis_id"]
        ).count() == 0

    def test_malicious_batch_groups_equal_flows_in_one_review(
        self, client_malicious, make_device, db, high_conf_review_threshold
    ):
        """Con umbral determinista: 2 flujos maliciosos iguales → 1 fila que cuenta 2."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["review_count"] == 1

        reviews = db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == data["analysis_id"]
        ).all()
        assert len(reviews) == 1
        assert reviews[0].review_metadata["flow_count"] == 2
        assert reviews[0].review_metadata["flow_indices"] == [0, 1]
        for r in reviews:
            assert r.reason == ReviewReason.HIGH_CONFIDENCE_MALICIOUS
            assert r.final_classification == "malicious"

    def test_reviews_endpoint_returns_seeded_record(self, client, db):
        """GET /api/traffic/reviews devuelve la fila sembrada, con sus valores."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        seeded = ClassificationReview(
            reason=ReviewReason.MODEL_DISAGREEMENT,
            final_classification="malicious",
            overall_confidence=0.42,
            review_metadata={"reasons": ["MODEL_DISAGREEMENT", "LOW_CONFIDENCE"]},
        )
        db.add(seeded)
        db.flush()

        resp = client.get("/api/traffic/reviews")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 1
        assert data["pending_review"] == 1
        assert data["summary_by_reason"]["MODEL_DISAGREEMENT"] == 1
        assert len(data["records"]) == 1

        rec = data["records"][0]
        assert rec["reason"] == "MODEL_DISAGREEMENT"
        assert rec["reasons"] == ["MODEL_DISAGREEMENT", "LOW_CONFIDENCE"]
        assert rec["overall_confidence"] == pytest.approx(0.42, abs=1e-6)
        assert rec["reviewed"] is False

    def test_reviews_filter_by_reason_selects_matching_rows(self, client, db):
        """El filtro ?reason= devuelve solo las filas de ese motivo primario."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        db.add(ClassificationReview(
            reason=ReviewReason.LOW_CONFIDENCE,
            final_classification="malicious", overall_confidence=0.3,
        ))
        db.add(ClassificationReview(
            reason=ReviewReason.BORDERLINE_BENIGN,
            final_classification="benign", overall_confidence=0.7,
        ))
        db.flush()

        resp = client.get("/api/traffic/reviews?reason=LOW_CONFIDENCE")
        assert resp.status_code == 200
        records = resp.json()["records"]
        assert len(records) == 1
        assert records[0]["reason"] == "LOW_CONFIDENCE"

    def test_reviews_invalid_reason_returns_400(self, client, db):
        """GET /api/traffic/reviews?reason=INVALID should return 400."""
        resp = client.get("/api/traffic/reviews?reason=INVALID")
        assert resp.status_code == 400

    def test_review_update_marks_as_reviewed(self, client_malicious, make_device, db):
        """PATCH /api/traffic/reviews/:id should mark review as reviewed."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        device = make_device()

        # Create a review manually
        review = ClassificationReview(
            device_id=device.id,
            reason=ReviewReason.LOW_CONFIDENCE,
            prediction_rf="DoS_DDoS",
            prediction_lgb="DoS_DDoS",
            confidence_rf=0.55,
            confidence_lgb=0.60,
            overall_confidence=0.58,
            final_classification="malicious",
            attack_type="DoS_DDoS",
        )
        db.add(review)
        db.flush()

        resp = client_malicious.patch(f"/api/traffic/reviews/{review.id}", json={
            "analyst_verdict": "true_positive",
            "notes": "Confirmed DDoS attack",
            "reviewed_by": "analyst1",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["review"]["reviewed"] is True
        assert data["review"]["analyst_verdict"] == "true_positive"

    def test_review_update_not_found(self, client):
        """PATCH /api/traffic/reviews/99999 should return 404."""
        resp = client.patch("/api/traffic/reviews/99999", json={
            "analyst_verdict": "false_positive",
        })
        assert resp.status_code == 404


# ══════════════════════════════════════════════════════════════════
# Fase 3B — Semántica de confianza y consolidación de revisiones
# ══════════════════════════════════════════════════════════════════

def _raw_result(rf_label, rf_conf, lgb_label, lgb_conf, attack_type=None, is_anomaly=False):
    """
    Construye un `result` crudo como el que produce TwoLevelPredictor._predict_df,
    sin cargar modelos. `*_conf` es la confianza de la clase predicha por cada
    modelo (max de predict_proba), igual que en el pipeline actual.
    """
    is_mal = rf_label != "Benign" or lgb_label != "Benign"
    return {
        "is_malicious": is_mal,
        "is_anomaly": is_anomaly,
        "attack_type": attack_type if is_mal else None,
        "confidence": 0.0,
        "predictions": {
            "l1_random_forest": {"label": rf_label, "confidence": rf_conf},
            "l1_lightgbm": {"label": lgb_label, "confidence": lgb_conf},
            "l1_isolation_forest": {"is_anomaly": is_anomaly, "anomaly_score": -0.3},
        },
    }


def _scored(*args, **kwargs):
    """Aplica el post-procesado completo (voting + umbral) a un result crudo."""
    from app.api.traffic import _apply_weighted_voting, _apply_confidence_threshold

    r = _raw_result(*args, **kwargs)
    _apply_weighted_voting([r])
    _apply_confidence_threshold([r])
    return r


# P(malicioso) que produce el fixture `client_malicious`:
#   RF  Malicious conf 0.90  →  P_RF(mal)  = 0.90
#   LGB Malicious conf 0.85  →  P_LGB(mal) = 0.85
#   combinada = 0.5*0.90 + 0.5*0.85 = 0.875   → class_confidence = 0.875
_MALICIOUS_FIXTURE_PROB = 0.875


@pytest.fixture
def high_conf_review_threshold(monkeypatch):
    """
    Baja el umbral de HIGH_CONFIDENCE_MALICIOUS a 0.85 durante la prueba.

    Con el valor por defecto (0.95) el predictor malicioso de prueba
    (P(malicioso)=0.875) no dispara NINGÚN motivo, así que las aserciones sobre
    revisiones serían vacías. Con 0.85 dispara exactamente uno:
    HIGH_CONFIDENCE_MALICIOUS — y solo ese, porque no hay desacuerdo
    (ambos modelos dicen malicioso), la confianza de clase no es baja
    (0.875 > 0.60) y la clase final no es benigna.

    monkeypatch restaura el valor original al terminar cada prueba.
    """
    from app.config import settings

    original = settings.review_high_confidence_malicious_threshold
    monkeypatch.setattr(settings, "review_high_confidence_malicious_threshold", 0.85)
    assert settings.review_high_confidence_malicious_threshold == 0.85
    yield 0.85
    # monkeypatch deshace el cambio; se comprueba en la prueba de restauración.
    assert original == 0.95


class TestConfidenceSemantics:
    """Contrato semántico v2: malicious_probability vs class_confidence."""

    def test_benign_high_certainty_has_high_class_confidence(self):
        """Benigno con P(malicioso)=0,05 → class_confidence ≈ 0,95."""
        r = _scored("Benign", 0.95, "Benign", 0.95)
        assert r["classification_status"] == "benign"
        assert r["malicious_probability"] == pytest.approx(0.05, abs=1e-4)
        assert r["class_confidence"] == pytest.approx(0.95, abs=1e-4)

    def test_malicious_high_certainty_has_high_class_confidence(self):
        """Malicioso con P(malicioso)=0,95 → class_confidence ≈ 0,95."""
        r = _scored("Malicious", 0.95, "Malicious", 0.95, attack_type="DoS_DDoS")
        assert r["classification_status"] == "malicious"
        assert r["malicious_probability"] == pytest.approx(0.95, abs=1e-4)
        assert r["class_confidence"] == pytest.approx(0.95, abs=1e-4)

    def test_class_confidence_is_complement_for_benign(self):
        r = _scored("Benign", 0.70, "Benign", 0.70)
        assert r["class_confidence"] == pytest.approx(1.0 - r["malicious_probability"], abs=1e-4)

    def test_confidence_is_legacy_alias_of_malicious_probability(self):
        for r in (
            _scored("Benign", 0.95, "Benign", 0.95),
            _scored("Malicious", 0.95, "Malicious", 0.95),
            _scored("Malicious", 0.80, "Benign", 0.80),
        ):
            assert r["confidence"] == r["malicious_probability"]

    def test_per_model_confidence_is_untouched(self):
        """El DQN depende de predictions.l1_*.confidence: no debe cambiar."""
        r = _scored("Benign", 0.95, "Benign", 0.92)
        assert r["predictions"]["l1_random_forest"]["confidence"] == 0.95
        assert r["predictions"]["l1_lightgbm"]["confidence"] == 0.92
        assert r["predictions"]["l1_random_forest"]["label"] == "Benign"

    def test_or_rule_preserved_on_disagreement(self):
        """RF malicioso + LGB benigno → clase final malicious (regla OR)."""
        r = _scored("Malicious", 0.90, "Benign", 0.90)
        assert r["is_malicious"] is True
        assert r["classification_status"] == "malicious"

    def test_semantics_version_stamped(self):
        r = _scored("Benign", 0.95, "Benign", 0.95)
        assert r["confidence_semantics_version"] == "v2"


class TestReviewConsolidation:
    """Una sola fila por flujo, con todos los motivos en review_metadata."""

    def _flag(self, db, result, flow_index=0):
        from app.api.traffic import _flag_for_review
        return _flag_for_review(db, result, None, None, flow_index=flow_index)

    def test_confident_benign_creates_no_review(self, db):
        """P(malicioso)=0,05 no es 'baja confianza': es un benigno seguro."""
        from app.models.classification_review import ClassificationReview

        r = _scored("Benign", 0.95, "Benign", 0.95)
        review = self._flag(db, r)
        assert review is None
        assert db.query(ClassificationReview).count() == 0

    def test_confident_malicious_no_low_confidence_reason(self, db):
        r = _scored("Malicious", 0.95, "Malicious", 0.95, attack_type="DoS_DDoS")
        review = self._flag(db, r)
        assert review is not None
        reasons = review.review_metadata["reasons"]
        assert "LOW_CONFIDENCE" not in reasons
        assert "HIGH_CONFIDENCE_MALICIOUS" in reasons

    def test_borderline_prediction_flags_low_confidence(self, db):
        """Ambos modelos malicioso con P(mal)≈0,52 → soporte flojo → revisión."""
        r = _scored("Malicious", 0.52, "Malicious", 0.52, attack_type="Fuzzing")
        review = self._flag(db, r)
        assert review is not None
        assert "LOW_CONFIDENCE" in review.review_metadata["reasons"]

    def test_model_disagreement_uses_new_enum(self, db):
        from app.models.classification_review import ReviewReason

        r = _scored("Malicious", 0.90, "Benign", 0.90, attack_type="Okiru")
        review = self._flag(db, r)
        assert review is not None
        assert "MODEL_DISAGREEMENT" in review.review_metadata["reasons"]
        assert review.reason == ReviewReason.MODEL_DISAGREEMENT

    def test_multiple_reasons_single_row_with_priority(self, db):
        """Desacuerdo + baja confianza → 1 fila, primario MODEL_DISAGREEMENT."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        # RF malicioso 0.55 / LGB benigno 0.95 → P(mal)=0.5*0.55+0.5*0.05=0.30
        # clase final malicious (OR) con class_confidence 0.30 → baja confianza
        r = _scored("Malicious", 0.55, "Benign", 0.95, attack_type="Attack")
        review = self._flag(db, r)
        db.flush()

        assert db.query(ClassificationReview).count() == 1
        reasons = review.review_metadata["reasons"]
        assert "MODEL_DISAGREEMENT" in reasons
        assert "LOW_CONFIDENCE" in reasons
        assert review.reason == ReviewReason.MODEL_DISAGREEMENT
        assert review.review_metadata["primary_reason"] == "MODEL_DISAGREEMENT"

    def test_review_metadata_carries_both_magnitudes(self, db):
        r = _scored("Malicious", 0.52, "Malicious", 0.52, attack_type="Fuzzing")
        review = self._flag(db, r, flow_index=7)
        meta = review.review_metadata
        assert meta["malicious_probability"] == pytest.approx(0.52, abs=1e-4)
        assert meta["class_confidence"] == pytest.approx(0.52, abs=1e-4)
        assert meta["confidence_semantics_version"] == "v2"
        assert meta["flow_index"] == 7
        assert "predictions" in meta

    def test_overall_confidence_stores_class_confidence(self, db):
        r = _scored("Benign", 0.65, "Benign", 0.65)   # P(mal)=0.35, class_conf=0.65
        review = self._flag(db, r)
        assert review is not None
        assert review.overall_confidence == pytest.approx(0.65, abs=1e-4)


class TestReviewGrouping:
    def test_large_attack_leaves_few_rows_and_keeps_the_most_doubtful(self, db):
        from app.api.traffic import _flag_batch_for_review
        from app.models.classification_review import ClassificationReview

        seguros = [_scored("Malicious", 0.99, "Malicious", 0.99, attack_type="DoS_DDoS")] * 5000
        flojo = _scored("Malicious", 0.96, "Malicious", 0.96, attack_type="DoS_DDoS")
        dudoso = _scored("Malicious", 0.90, "Benign", 0.90, attack_type="DoS_DDoS")
        n = _flag_batch_for_review(db, seguros + [flojo, dudoso], None, None)

        filas = db.query(ClassificationReview).all()
        assert n == len(filas) == 2
        por_flujos = {f.review_metadata["flow_count"]: f for f in filas}
        assert set(por_flujos) == {5001, 1}
        grupo = por_flujos[5001].review_metadata
        assert grupo["flow_index"] == 5000            # el de menor soporte
        assert len(grupo["flow_indices"]) == 20


class TestSingleBatchEquivalence:
    """
    El mismo flujo debe comportarse igual por /analyze y /analyze-batch.

    Todas las pruebas usan `high_conf_review_threshold` para que el escenario
    sea determinista: con el umbral en 0.85 el predictor malicioso dispara
    exactamente un motivo por flujo.
    """

    def test_single_creates_exactly_one_review(
        self, client_malicious, make_device, db, high_conf_review_threshold
    ):
        from app.models.classification_review import ClassificationReview, ReviewReason

        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        analysis_id = data["analysis_id"]

        assert data["review_count"] == 1

        rows = db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == analysis_id
        ).all()
        assert len(rows) == 1

        row = rows[0]
        assert row.reason == ReviewReason.HIGH_CONFIDENCE_MALICIOUS
        assert row.review_metadata["reasons"] == ["HIGH_CONFIDENCE_MALICIOUS"]
        assert row.review_metadata["primary_reason"] == "HIGH_CONFIDENCE_MALICIOUS"
        assert row.review_metadata["flow_index"] == 0
        assert row.traffic_analysis_id == analysis_id
        assert row.review_metadata["malicious_probability"] == pytest.approx(
            _MALICIOUS_FIXTURE_PROB, abs=1e-4
        )
        assert row.overall_confidence == pytest.approx(_MALICIOUS_FIXTURE_PROB, abs=1e-4)

    def test_batch_creates_one_review_per_group(
        self, client_malicious, make_device, db, high_conf_review_threshold
    ):
        from app.models.classification_review import ClassificationReview, ReviewReason

        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        analysis_id = data["analysis_id"]

        assert data["review_count"] == 1

        rows = db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == analysis_id
        ).all()
        assert len(rows) == 1
        assert rows[0].review_metadata["flow_count"] == 3
        assert rows[0].review_metadata["flow_indices"] == [0, 1, 2]

        for r in rows:
            assert r.traffic_analysis_id == analysis_id
            assert r.reason == ReviewReason.HIGH_CONFIDENCE_MALICIOUS
            assert r.review_metadata["reasons"] == ["HIGH_CONFIDENCE_MALICIOUS"]

    def test_single_and_batch_agree_on_semantics_and_reviews(
        self, client_malicious, make_device, db, high_conf_review_threshold
    ):
        """Mismo flujo por los dos caminos → misma semántica y una revisión cada uno."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        dev_single = make_device()
        dev_batch = make_device()

        single_resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": dev_single.id,
        }).json()
        batch_resp = client_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA, "device_id": dev_batch.id,
        }).json()

        single = single_resp["result"]
        batch = batch_resp["results"][0]

        # Misma semántica, con valores concretos (no solo "iguales entre sí")
        assert single["classification_status"] == batch["classification_status"] == "malicious"
        assert single["malicious_probability"] == batch["malicious_probability"]
        assert single["malicious_probability"] == pytest.approx(
            _MALICIOUS_FIXTURE_PROB, abs=1e-4
        )
        assert single["class_confidence"] == batch["class_confidence"]
        assert single["class_confidence"] == pytest.approx(_MALICIOUS_FIXTURE_PROB, abs=1e-4)

        # Una revisión por cada camino
        assert single_resp["review_count"] == 1
        assert batch_resp["review_count"] == 1

        # Filas distinguidas por su analysis_id
        single_rows = db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == single_resp["analysis_id"]
        ).all()
        batch_rows = db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == batch_resp["analysis_id"]
        ).all()
        assert len(single_rows) == 1
        assert len(batch_rows) == 1
        assert single_resp["analysis_id"] != batch_resp["analysis_id"]

        # Mismo motivo por ambos caminos
        assert single_rows[0].reason == batch_rows[0].reason == ReviewReason.HIGH_CONFIDENCE_MALICIOUS
        assert single_rows[0].review_metadata["reasons"] == batch_rows[0].review_metadata["reasons"]
        assert single_rows[0].review_metadata["flow_index"] == 0
        assert batch_rows[0].review_metadata["flow_index"] == 0

    def test_default_threshold_produces_no_review_for_this_fixture(
        self, client_malicious, make_device, db
    ):
        """
        Control del fixture: SIN bajar el umbral, P(malicioso)=0.875 no dispara
        ningún motivo. Documenta por qué las demás pruebas necesitan monkeypatch.
        """
        from app.models.classification_review import ClassificationReview

        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        assert resp.status_code == 200
        assert resp.json()["review_count"] == 0
        assert db.query(ClassificationReview).filter(
            ClassificationReview.traffic_analysis_id == resp.json()["analysis_id"]
        ).count() == 0


class TestAlertConfidenceWording:
    """La alerta debe hablar de probabilidad de tráfico malicioso, no de 'confianza'."""

    def test_alert_description_and_metadata_use_v2_semantics(
        self, client_malicious, make_device, db
    ):
        from app.models.alert import Alert

        device = make_device()
        resp = client_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["alert"] is not None, "se esperaba una alerta para un flujo malicioso"

        alert = db.query(Alert).filter(Alert.id == data["alert"]["alert_id"]).first()
        assert alert is not None

        assert "Probabilidad de trafico malicioso" in alert.description
        assert "Confianza promedio" not in alert.description

        result = data["result"]
        meta = alert.alert_metadata
        assert meta["malicious_probability"] == pytest.approx(
            result["malicious_probability"], abs=1e-6
        )
        assert meta["class_confidence"] == pytest.approx(
            result["class_confidence"], abs=1e-6
        )
        assert meta["confidence_semantics_version"] == "v2"
        # El valor mostrado proviene de malicious_probability
        assert f"{result['malicious_probability']:.2%}" in alert.description


class TestPersistenceSemanticsV2:
    def test_prediction_confidence_stores_class_confidence(self, client, make_device, db):
        """Un benigno seguro debe persistir confianza ALTA, no P(malicioso) baja."""
        from app.models.traffic_analysis import TrafficAnalysis

        device = make_device()
        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        analysis_id = resp.json()["analysis_id"]
        row = db.query(TrafficAnalysis).filter(TrafficAnalysis.id == analysis_id).first()

        assert row.classification == "benign"
        assert row.prediction_confidence > 0.5
        meta = row.analysis_metadata
        assert meta["confidence_semantics_version"] == "v2"
        assert meta["malicious_probability"] < 0.5
        assert row.prediction_confidence == pytest.approx(
            1.0 - meta["malicious_probability"], abs=1e-4
        )

    def test_batch_summary_keeps_both_averages(self, client, make_device, db):
        from app.models.traffic_analysis import TrafficAnalysis

        device = make_device()
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        analysis_id = resp.json()["analysis_id"]
        row = db.query(TrafficAnalysis).filter(TrafficAnalysis.id == analysis_id).first()
        meta = row.analysis_metadata
        assert "avg_malicious_probability" in meta
        assert "avg_class_confidence" in meta
        assert row.prediction_confidence == pytest.approx(meta["avg_class_confidence"], abs=1e-4)


class TestReviewBackwardCompatibility:
    def test_historical_row_without_metadata_still_serializes(self, db):
        """Filas previas a la Fase 3B no tienen 'reasons': se deriva de reason."""
        from app.models.classification_review import ClassificationReview, ReviewReason

        legacy = ClassificationReview(
            reason=ReviewReason.UNKNOWN_TRAFFIC,
            final_classification="benign",
            overall_confidence=0.2,
            review_metadata=None,
        )
        db.add(legacy)
        db.flush()

        data = legacy.to_dict()
        assert data["reason"] == "UNKNOWN_TRAFFIC"
        assert data["reasons"] == ["UNKNOWN_TRAFFIC"]

    def test_v2_row_exposes_full_reason_list(self, db):
        from app.api.traffic import _flag_for_review

        r = _scored("Malicious", 0.55, "Benign", 0.95, attack_type="Attack")
        review = _flag_for_review(db, r, None, None, flow_index=0)
        db.flush()
        data = review.to_dict()
        assert set(data["reasons"]) == {"MODEL_DISAGREEMENT", "LOW_CONFIDENCE"}
        assert data["reason"] == "MODEL_DISAGREEMENT"

    def test_legacy_enum_value_still_accepted_by_filter(self, client, db):
        """El endpoint sigue aceptando el motivo histórico."""
        resp = client.get("/api/traffic/reviews?reason=UNKNOWN_TRAFFIC")
        assert resp.status_code == 200


# ══════════════════════════════════════════════════════════════════
# Fase 4B2 — Contrato en los endpoints
# ══════════════════════════════════════════════════════════════════

class TestContractAtEndpoints:
    """Un lote que incumple el contrato se rechaza sin efectos colaterales."""

    def test_batch_with_one_invalid_flow_returns_422(self, client):
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, {}],
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert detail["error"] == "feature_contract_violation"
        assert [f["flow_index"] for f in detail["invalid_flows"]] == [1]

    def test_rejected_batch_persists_nothing(self, client, make_device, db):
        """Ni TrafficAnalysis, ni revisiones, ni alertas."""
        from app.models.traffic_analysis import TrafficAnalysis
        from app.models.classification_review import ClassificationReview
        from app.models.alert import Alert

        device = make_device()
        before = (
            db.query(TrafficAnalysis).count(),
            db.query(ClassificationReview).count(),
            db.query(Alert).count(),
        )
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, {"Protocol": 1.0}],
            
            "device_id": device.id,
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 422
        after = (
            db.query(TrafficAnalysis).count(),
            db.query(ClassificationReview).count(),
            db.query(Alert).count(),
        )
        assert before == after, "un lote rechazado no debe persistir nada"

    def test_batch_exposes_contract_once_not_per_result(self, client):
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "feature_contract" in data
        assert data["feature_contract"]["n_flows"] == 2
        for r in data["results"]:
            assert "feature_contract" not in r, "no debe repetirse por resultado"

    def test_single_persists_feature_contract(self, client, make_device, db):
        from app.models.traffic_analysis import TrafficAnalysis

        device = make_device()
        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA, "device_id": device.id,
        })
        assert resp.status_code == 200
        row = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == resp.json()["analysis_id"]
        ).first()
        fc = row.analysis_metadata["feature_contract"]
        assert fc["feature_schema_version"] == SCHEMA
        assert fc["n_features"] == 76

    def test_batch_persists_feature_contract_once(self, client, make_device, db):
        from app.models.traffic_analysis import TrafficAnalysis

        device = make_device()
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            
            "device_id": device.id,
            "feature_schema_version": SCHEMA,
        })
        row = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == resp.json()["analysis_id"]
        ).first()
        fc = row.analysis_metadata["feature_contract"]
        assert fc["feature_schema_version"] == SCHEMA
        assert fc["n_flows"] == 2


class TestBatchContractIsAtomic:
    """
    El resumen del contrato viaja con sus resultados, no en el predictor.

    El predictor es un singleton compartido entre peticiones: guardar el resumen
    como atributo de instancia podría emparejar el resumen de un lote con los
    resultados de otro.
    """

    def test_predict_batch_returns_results_and_summary_together(self):
        predictor = _make_mock_predictor(is_malicious=False)
        results, summary = predictor.predict_batch(
            [SAMPLE_FEATURES, SAMPLE_FEATURES], SCHEMA
        )
        assert len(results) == 2
        assert summary["n_flows"] == 2
        assert summary["feature_schema_version"] == SCHEMA

    def test_predictor_keeps_no_contract_state(self):
        predictor = _make_mock_predictor(is_malicious=False)
        predictor.predict_batch([SAMPLE_FEATURES], SCHEMA)
        assert not hasattr(predictor, "last_contract_summary")

    def test_two_batches_do_not_share_summary(self):
        """Dos lotes de tamaño distinto: cada resumen refleja el suyo."""
        predictor = _make_mock_predictor(is_malicious=False)
        _, first = predictor.predict_batch([SAMPLE_FEATURES], SCHEMA)
        _, second = predictor.predict_batch(
            [SAMPLE_FEATURES, SAMPLE_FEATURES, SAMPLE_FEATURES], SCHEMA
        )
        assert first["n_flows"] == 1
        assert second["n_flows"] == 3

    def test_endpoint_still_exposes_and_persists_summary_once(
        self, client, make_device, db
    ):
        from app.models.traffic_analysis import TrafficAnalysis

        device = make_device()
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES],
            
            "device_id": device.id,
            "feature_schema_version": SCHEMA,
        })
        assert resp.status_code == 200
        data = resp.json()

        # Una sola vez en la raíz
        assert data["feature_contract"]["n_flows"] == 2
        for r in data["results"]:
            assert "feature_contract" not in r

        # Y persistido
        row = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == data["analysis_id"]
        ).first()
        assert row.analysis_metadata["feature_contract"]["n_flows"] == 2


class TestUnknownDevice:
    """Un device_id inexistente da 404 y no persiste nada (antes: 500 por clave foránea)."""

    def test_single_unknown_device_returns_404(self, client, db):
        from app.models.traffic_analysis import TrafficAnalysis
        before = db.query(TrafficAnalysis).count()
        resp = client.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES, "feature_schema_version": SCHEMA, "device_id": 999999})
        assert resp.status_code == 404
        assert db.query(TrafficAnalysis).count() == before

    def test_batch_unknown_device_returns_404(self, client):
        resp = client.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES], "feature_schema_version": SCHEMA, "device_id": 999999})
        assert resp.status_code == 404

"""
End-to-End Integration Tests for IoT Security Pipeline — Objective 4

Tests the complete chain with real DB operations (SQLite) and mocked ML predictor:
  POST /api/traffic/analyze
    -> TwoLevelPredictor (mocked)
    -> DB persistence (TrafficAnalysis table)
    -> AlertService.create_alert()
    -> RecommendationService.generate_recommendations_from_alert()
    -> Device risk_score update

Verifies decision-making quality: alert severity, recommendation content,
and industry standard references.
"""

import pytest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from fastapi.testclient import TestClient

from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.models.recommendation import Recommendation
from app.models.traffic_analysis import TrafficAnalysis

# Reuse helpers from existing test module
from tests.test_unit_traffic_analysis import _make_mock_predictor, SAMPLE_FEATURES
from tests.v4_helpers import SCHEMA, SPEC, make_predictor


# ── Dataset paths ─────────────────────────────────────────────────
# Resolved from this file, never from the current working directory.
# backend/tests/test_e2e_pipeline.py -> parents[2] == repo root
#
# Desde 2026-12 la fuente GothAM es la salida del extractor v4 (la misma que
# ve la plataforma), no el CSV del conversor antiguo de data/Validacion GothAM.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
CACHE_ROOT = PROJECT_ROOT / "Datasets_IoT" / "cache_v4"
GOTHAM_DIR = CACHE_ROOT / "Validacion_externa" / "GothAM" / "extract_v3"
GOTHAM_MIRAI = GOTHAM_DIR / "mirai prueba.parquet"


def _require_gotham(path: Path) -> None:
    """
    Skip only when the extracted cache isn't present at all (repositorio sin datos).

    If the cache IS present but the file is missing, fail loudly: that means the
    path is stale, not that the data is unavailable.
    """
    if not CACHE_ROOT.is_dir():
        pytest.skip(f"Cache del extractor v4 no disponible ({CACHE_ROOT})")
    if not path.exists():
        pytest.fail(f"No se encuentra {path} aunque {CACHE_ROOT} existe: ruta obsoleta.")


# ── Fixtures ──────────────────────────────────────────────────────

@pytest.fixture
def client_e2e_malicious(db):
    """TestClient with malicious predictor, real DB, recommendations enabled."""
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor

    def override_get_db():
        yield db

    mock_predictor = _make_mock_predictor(is_malicious=True, attack_type="Reconnaissance")

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: mock_predictor

    yield TestClient(app)

    app.dependency_overrides.clear()


@pytest.fixture
def client_e2e_benign(db):
    """TestClient with benign predictor."""
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor

    def override_get_db():
        yield db

    mock_predictor = _make_mock_predictor(is_malicious=False)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: mock_predictor

    yield TestClient(app)

    app.dependency_overrides.clear()


@pytest.fixture
def gotham_mirai_features():
    """
    Primeros 5 flujos de `mirai prueba` tal como los produjo el extractor v4
    (GothAM, laboratorio emulado), con las 68 columnas del contrato; un valor
    no finito viaja como null.
    """
    import math
    _require_gotham(GOTHAM_MIRAI)
    df = pd.read_parquet(GOTHAM_MIRAI, columns=list(SPEC.stored)).head(5)
    return [{c: (None if not math.isfinite(float(v)) else float(v)) for c, v in row.items()}
            for row in df.to_dict(orient="records")]


@pytest.fixture
def client_gotham_contract(db, gotham_mirai_features):
    """
    TestClient con predictor SIMULADO (FakeEngine) y el contrato v4 real: ejercita
    la validación y la conversión con filas auténticas del extractor v4. No es
    inferencia ML real (esa se prueba en test_unit_predictor_v4.py).
    """
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor

    predictor = make_predictor([True], family="Reconnaissance")

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: predictor
    yield TestClient(app)
    app.dependency_overrides.clear()


# ── Full pipeline chain tests ─────────────────────────────────────

class TestE2EPipelineChain:
    """Verify the complete detection -> alert -> recommendation chain."""

    @patch("app.services.alert_service.settings")
    def test_malicious_flow_full_chain(
        self, mock_settings, client_e2e_malicious, db, make_device
    ):
        """
        Malicious flow -> TrafficAnalysis persisted -> Alert created
        -> Recommendation generated -> device risk_score updated.
        """
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        resp = client_e2e_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
            "source_ip": "192.168.2.30",
            "destination_ip": "192.168.2.41",
        })
        assert resp.status_code == 200
        data = resp.json()

        # 1. Prediction correct
        assert data["result"]["is_malicious"] is True
        assert data["result"]["attack_type"] == "Reconnaissance"

        # 2. TrafficAnalysis persisted
        assert data["analysis_id"] is not None
        record = db.query(TrafficAnalysis).filter(
            TrafficAnalysis.id == data["analysis_id"]
        ).first()
        assert record is not None
        assert record.classification == "malicious"

        # 3. Alert created
        assert data["alert"] is not None
        alert = db.query(Alert).filter(
            Alert.id == data["alert"]["alert_id"]
        ).first()
        assert alert is not None
        assert alert.alert_type == AlertType.MALICIOUS_TRAFFIC
        assert alert.device_id == device.id

        # 4. Recommendation generated
        recs = db.query(Recommendation).filter(
            Recommendation.alert_id == alert.id
        ).all()
        assert len(recs) >= 1

        # 5. Device risk_score updated
        db.refresh(device)
        assert device.risk_score is not None

    def test_benign_flow_no_alert_chain(
        self, client_e2e_benign, db, make_device
    ):
        """
        Benign flow -> TrafficAnalysis persisted as benign -> NO Alert -> NO Recommendation.
        """
        device = make_device()
        resp = client_e2e_benign.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()

        assert data["result"]["is_malicious"] is False
        assert data["analysis_id"] is not None
        assert data["alert"] is None

        # No alerts created for this device
        alerts = db.query(Alert).filter(Alert.device_id == device.id).all()
        assert len(alerts) == 0

    @patch("app.services.alert_service.settings")
    def test_batch_malicious_creates_alert(
        self, mock_settings, client_e2e_malicious, db, make_device
    ):
        """Batch of malicious flows creates an alert with summary."""
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        resp = client_e2e_malicious.post("/api/traffic/analyze-batch", json={
            "flows": [SAMPLE_FEATURES, SAMPLE_FEATURES, SAMPLE_FEATURES],
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        assert resp.status_code == 200
        data = resp.json()

        assert data["summary"]["malicious_count"] == 3
        assert data["alert"] is not None

    def test_gotham_features_accepted(
        self, client_gotham_contract, db, make_device, gotham_mirai_features
    ):
        """
        Las 68 columnas del extractor v4 se aceptan bajo `cicflow_base_v3` y el
        backend calcula las ocho derivadas (76 en total).
        """
        from app.services.feature_contract_v4 import DERIVED_FEATURES

        device = make_device()
        for flow_features in gotham_mirai_features[:3]:
            resp = client_gotham_contract.post("/api/traffic/analyze", json={
                "features": flow_features,
                "device_id": device.id,
                "feature_schema_version": SCHEMA,
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["result"]["is_malicious"] is True
            contract = data["result"]["feature_contract"]
            assert contract["feature_schema_version"] == "cicflow_base_v3"
            assert contract["model_contract"] == "cicflow_v4b"
            assert contract["derived_computed"] == list(DERIVED_FEATURES)
            assert contract["n_features"] == 76

    def test_gotham_without_schema_version_is_rejected(
        self, client_gotham_contract, make_device, gotham_mirai_features
    ):
        """Sin declarar la versión del extractor v4, el lote se rechaza."""
        device = make_device()
        resp = client_gotham_contract.post("/api/traffic/analyze", json={
            "features": gotham_mirai_features[0],
            "device_id": device.id,
        })
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert detail["required_schema"] == "cicflow_base_v3"


# ── Decision quality tests ────────────────────────────────────────

class TestE2EDecisionQuality:
    """Evaluate the quality of automated decision-making."""

    @patch("app.services.alert_service.settings")
    def test_alert_severity_high_or_critical(
        self, mock_settings, client_e2e_malicious, db, make_device
    ):
        """Malicious traffic alerts should have severity HIGH or CRITICAL."""
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        resp = client_e2e_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        data = resp.json()
        assert data["alert"]["severity"] in ("high", "critical")

    @patch("app.services.alert_service.settings")
    def test_recommendation_has_actionable_steps(
        self, mock_settings, client_e2e_malicious, db, make_device
    ):
        """Recommendations should contain concrete, structured action steps."""
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        resp = client_e2e_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        data = resp.json()
        alert_id = data["alert"]["alert_id"]

        recs = db.query(Recommendation).filter(
            Recommendation.alert_id == alert_id
        ).all()
        assert len(recs) >= 1
        rec = recs[0]

        # Verify action_items structure
        assert rec.action_items is not None
        assert len(rec.action_items) >= 5
        for item in rec.action_items:
            assert "step" in item
            assert "action" in item
            assert "details" in item

    @patch("app.services.alert_service.settings")
    def test_recommendation_references_industry_standards(
        self, mock_settings, client_e2e_malicious, db, make_device
    ):
        """Recommendations should reference NIST or CIS standards."""
        mock_settings.auto_generate_recommendations = True
        mock_settings.notification_send_on_alert = False

        device = make_device()
        resp = client_e2e_malicious.post("/api/traffic/analyze", json={
            "features": SAMPLE_FEATURES,
            "feature_schema_version": SCHEMA,
            "device_id": device.id,
        })
        data = resp.json()
        alert_id = data["alert"]["alert_id"]

        recs = db.query(Recommendation).filter(
            Recommendation.alert_id == alert_id
        ).all()
        assert len(recs) >= 1
        rec = recs[0]

        # Check references mention industry standards
        assert rec.references is not None
        assert len(rec.references) >= 1
        ref_text = " ".join(
            str(r.get("title", "")) + " " + str(r.get("url", ""))
            for r in rec.references
        ).lower()
        assert "nist" in ref_text or "cis" in ref_text or "sans" in ref_text


# ── Dataset path resolution ───────────────────────────────────────

class TestDatasetPathResolution:
    """
    Guard the Fase 1 path repair.

    These tests need no dataset on disk: they assert the *shape* of the
    resolved paths, so a future move of Datasets_IoT/data fails here loudly
    instead of degrading into a silently-passing skip.
    """

    def test_project_root_resolves_from_file_not_cwd(self):
        assert (PROJECT_ROOT / "Datasets_IoT").is_dir()
        assert (PROJECT_ROOT / "backend" / "tests").is_dir()

    def test_gotham_dir_sits_under_the_v4_cache(self):
        assert GOTHAM_DIR.name == "extract_v3"
        assert GOTHAM_DIR.parent.name == "GothAM"
        assert CACHE_ROOT.name == "cache_v4"

    def test_mirai_source_is_extractor_v4_output(self):
        assert GOTHAM_MIRAI.parent == GOTHAM_DIR
        assert GOTHAM_MIRAI.suffix == ".parquet"

    def test_no_absolute_path_bound_to_a_specific_machine(self):
        assert GOTHAM_MIRAI.is_absolute()
        assert Path.home().name not in str(GOTHAM_MIRAI.relative_to(PROJECT_ROOT))

    def test_gotham_source_is_locatable_when_data_is_present(self):
        if not CACHE_ROOT.is_dir():
            pytest.skip(f"Cache del extractor v4 no disponible ({CACHE_ROOT})")
        assert GOTHAM_MIRAI.exists(), f"{GOTHAM_MIRAI} no existe aunque {CACHE_ROOT} sí: ruta obsoleta."

"""
Desacople entre la recomendación de acciones y la generación de alertas.

Historia:
- Fases 8A y 8A.1: se retiró el «DQN filter», que dejaba al DQN v1 suprimir
  alertas. Estas pruebas garantizaban que ninguna decisión del DQN podía
  permitir, impedir ni modificar una alerta.
- 2026-12 (modelos v4-c): el DQN v3 no superó la validación por captura
  y la plataforma recomienda con la REGLA UMBRAL.
  Las garantías se conservan con el recomendador nuevo: la alerta depende solo
  de la detección, el umbral del lote y el cooldown; la recomendación viaja
  como información y su ausencia o su fallo no impiden la alerta.

Bloques:
  A. Estructurales (AST / firma).
  B. De endpoint, con el recomendador presente, ausente o fallando.
  C. De unidad sobre `_should_generate_alert`: umbral y cooldown.
  D. Configuración heredada `alert_dqn_min_action`: existe y no tiene efecto.

No se usa PostgreSQL: todo corre sobre la SQLite en memoria de `conftest.py`.
"""
import ast
import inspect
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import traffic as traffic_mod
from app.api.traffic import _should_generate_alert
from app.config import settings
from app.ml.recomendador import ThresholdRecommender
from app.models.alert import Alert
from tests.v4_helpers import batch_payload, make_predictor, payload

TRAFFIC_PY = Path(traffic_mod.__file__)


# ── Bloque A — estructura ────────────────────────────────────────────────────

def test_should_generate_alert_takes_no_recommendation():
    params = list(inspect.signature(_should_generate_alert).parameters)
    assert params == ["db", "device_id", "malicious_count", "total_flows"]


def test_should_generate_alert_body_has_no_recommender_logic():
    """El cuerpo (sin docstring) no menciona el DQN ni el recomendador."""
    tree = ast.parse(TRAFFIC_PY.read_text())
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_should_generate_alert")
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    dumped = " ".join(ast.dump(stmt) for stmt in body).lower()
    for forbidden in ("dqn", "recommend", "action_id", "alert_dqn_min_action"):
        assert forbidden not in dumped, f"la lógica aún menciona {forbidden!r}"


def test_no_call_site_passes_a_recommendation():
    tree = ast.parse(TRAFFIC_PY.read_text())
    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call)
             and getattr(n.func, "id", getattr(n.func, "attr", "")) == "_should_generate_alert"]
    assert len(calls) == 2, f"se esperaban 2 llamadas (individual y batch), hay {len(calls)}"
    for call in calls:
        assert len(call.args) == 4
        names = [getattr(a, "id", "") for a in call.args]
        assert "recommendation" not in names and "dqn_decision" not in names
        assert not call.keywords


def test_traffic_module_never_reads_the_legacy_setting():
    assert "settings.alert_dqn_min_action" not in TRAFFIC_PY.read_text()


def test_dqn_engine_is_no_longer_loaded():
    """La plataforma ya no carga el DQN v1 ni expone `dqn_decision`."""
    source = TRAFFIC_PY.read_text()
    assert "DQNDecisionEngine" not in source
    assert "dqn_trained.pth" not in source
    assert '"dqn_decision"' not in source


def _executable_literals(tree) -> str:
    """Cadenas del código ejecutable, sin docstrings."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = list(node.body)
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                node.body = body[1:]
    return " ".join(n.value for n in ast.walk(tree)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str))


def test_no_suppression_reason_blames_the_recommender():
    literals = _executable_literals(ast.parse(TRAFFIC_PY.read_text()))
    assert "Suprimida: DQN" not in literals and "DQN filter" not in literals
    assert "Suprimida: recomend" not in literals
    assert "cooldown activo" in literals


# ── Bloque B — endpoint ──────────────────────────────────────────────────────

def _client(db, pattern):
    from app.main import app
    from app.database import get_db
    from app.api.traffic import get_predictor

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_predictor] = lambda: make_predictor(pattern)
    return TestClient(app), app


class _ExplodingRecommender:
    def __init__(self):
        self.calls = 0

    def recommend(self, *a, **k):
        self.calls += 1
        raise RuntimeError("recomendador caído — prueba")


@pytest.fixture(params=["regla", "ausente", "falla"])
def recommender(request):
    """Instala el recomendador en app.state y lo restaura después."""
    from app.main import app
    sentinel = object()
    previous = getattr(app.state, "recommender", sentinel)
    rec = {"regla": ThresholdRecommender(), "ausente": None, "falla": _ExplodingRecommender()}[request.param]
    app.state.recommender = rec
    yield request.param, rec
    if previous is sentinel:
        delattr(app.state, "recommender")
    else:
        app.state.recommender = previous


@pytest.fixture
def regla():
    from app.main import app
    sentinel = object()
    previous = getattr(app.state, "recommender", sentinel)
    app.state.recommender = ThresholdRecommender()
    yield app.state.recommender
    if previous is sentinel:
        delattr(app.state, "recommender")
    else:
        app.state.recommender = previous


def _expected(kind, action):
    return action if kind == "regla" else None


def test_single_endpoint_alert_is_independent_of_the_recommender(db, make_device, recommender):
    kind, rec = recommender
    client, app = _client(db, [True])
    try:
        device = make_device()
        resp = client.post("/api/traffic/analyze", json=payload(device_id=device.id))
    finally:
        app.dependency_overrides.clear()
    assert resp.status_code == 200
    body = resp.json()
    assert body["result"]["is_malicious"] is True
    assert body["alert"] is not None and body["alert_suppressed"] is None
    got = body["recommendation"]["action"] if body["recommendation"] else None
    assert got == _expected(kind, "isolate")
    if kind == "falla":
        assert rec.calls == 1
    alert = db.query(Alert).filter(Alert.id == body["alert"]["alert_id"]).first()
    assert alert.alert_metadata["recommendation"] == body["recommendation"]
    assert "Accion sugerida (requiere aprobacion humana)" in alert.description


def test_batch_endpoint_alert_is_independent_of_the_recommender(db, make_device, recommender):
    kind, _ = recommender
    client, app = _client(db, [True] * 10)
    try:
        device = make_device()
        body = client.post("/api/traffic/analyze-batch", json=batch_payload(10, device_id=device.id)).json()
    finally:
        app.dependency_overrides.clear()
    assert body["summary"]["malicious_count"] == 10
    assert body["alert"] is not None and body["alert_suppressed"] is None
    got = body["recommendation"]["action"] if body["recommendation"] else None
    assert got == _expected(kind, "isolate")
    alert = db.query(Alert).filter(Alert.id == body["alert"]["alert_id"]).first()
    assert alert.alert_metadata["recommendation"] == body["recommendation"]


def test_batch_below_threshold_is_suppressed_only_by_threshold(db, make_device, recommender):
    """40 % malicioso: sin alerta por umbral; la regla recomienda monitorear."""
    kind, _ = recommender
    client, app = _client(db, [True] * 4 + [False] * 6)
    try:
        device = make_device()
        body = client.post("/api/traffic/analyze-batch", json=batch_payload(10, device_id=device.id)).json()
    finally:
        app.dependency_overrides.clear()
    assert body["summary"]["malicious_count"] == 4
    assert body["alert"] is None
    assert "umbral" in body["alert_suppressed"].lower()
    assert "recomend" not in body["alert_suppressed"].lower()
    got = body["recommendation"]["action"] if body["recommendation"] else None
    assert got == _expected(kind, "monitor")


def test_exactly_at_threshold_alerts_and_recommends_isolation(db, make_device, regla):
    client, app = _client(db, [True] * 5 + [False] * 5)
    try:
        device = make_device()
        body = client.post("/api/traffic/analyze-batch", json=batch_payload(10, device_id=device.id)).json()
    finally:
        app.dependency_overrides.clear()
    assert (body["summary"]["malicious_count"], body["alert"] is not None, body["alert_suppressed"]) == (5, True, None)
    assert body["recommendation"]["action"] == "isolate"
    assert body["recommendation"]["or_malicious_rate"] == 0.5


def test_cooldown_at_endpoint_is_attributed_only_to_cooldown(db, make_device, regla):
    client, app = _client(db, [True] * 10)
    try:
        device = make_device()
        db.add(Alert(device_id=device.id, alert_type="malicious_traffic", title="previa",
                     description="previa", severity="HIGH", created_at=datetime.utcnow()))
        db.flush()
        body = client.post("/api/traffic/analyze-batch", json=batch_payload(10, device_id=device.id)).json()
    finally:
        app.dependency_overrides.clear()
    assert body["alert"] is None
    assert "cooldown" in body["alert_suppressed"].lower()
    # la recomendación sigue viajando aunque la alerta se suprima
    assert body["recommendation"]["action"] == "isolate"


def test_benign_batch_has_no_recommendation(db, make_device, regla):
    client, app = _client(db, [False])
    try:
        device = make_device()
        body = client.post("/api/traffic/analyze-batch", json=batch_payload(5, device_id=device.id)).json()
    finally:
        app.dependency_overrides.clear()
    assert body["summary"]["malicious_count"] == 0
    assert body["recommendation"] is None and body["alert"] is None


# ── Bloque C — umbral y cooldown en `_should_generate_alert` ─────────────────

def test_below_threshold_suppresses(db, make_device):
    device = make_device()
    should, reason = _should_generate_alert(db, device.id, 4, 10)
    assert should is False and "umbral" in reason.lower()


def test_exactly_at_threshold_passes(db, make_device):
    device = make_device()
    assert _should_generate_alert(db, device.id, 5, 10) == (True, "OK")


def test_above_threshold_passes(db, make_device):
    device = make_device()
    assert _should_generate_alert(db, device.id, 9, 10) == (True, "OK")


def test_cooldown_suppresses_and_the_reason_is_only_the_cooldown(db, make_device):
    device = make_device()
    db.add(Alert(device_id=device.id, alert_type="malicious_traffic", title="previa",
                 description="previa", severity="HIGH", created_at=datetime.utcnow()))
    db.flush()
    should, reason = _should_generate_alert(db, device.id, 10, 10)
    assert should is False and "cooldown" in reason.lower()


# ── Bloque D — configuración heredada ────────────────────────────────────────

def test_legacy_setting_exists_but_defaults_to_zero():
    assert type(settings).model_fields["alert_dqn_min_action"].default == 0


@pytest.mark.parametrize("legacy_value", [0, 1, 2, 3, 4])
def test_legacy_setting_value_changes_nothing(db, make_device, legacy_value):
    device = make_device()
    original = settings.alert_dqn_min_action
    try:
        settings.alert_dqn_min_action = legacy_value
        assert _should_generate_alert(db, device.id, 10, 10) == (True, "OK")
        assert _should_generate_alert(db, device.id, 1, 10)[0] is False
    finally:
        settings.alert_dqn_min_action = original

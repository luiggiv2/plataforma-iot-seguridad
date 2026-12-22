"""Las notas se guardan aunque el registro ya tuviera metadatos."""
import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models.alert import Alert
from app.models.recommendation import Recommendation


@pytest.fixture
def client(db):
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.pop(get_db, None)


def _releer(db, modelo, id_):
    db.expire_all()
    return db.get(modelo, id_)


def test_nota_al_resolver_alerta_con_metadatos(client, db, make_alert):
    alerta = make_alert()
    alerta.alert_metadata = {"source": "ml_traffic"}
    db.commit()
    r = client.post(f"/api/alerts/{alerta.id}/resolve", json={"resolution_notes": "era una prueba"})
    assert r.status_code == 200
    meta = _releer(db, Alert, alerta.id).alert_metadata
    assert meta == {"source": "ml_traffic", "resolution_notes": "era una prueba"}


def test_notas_de_recomendacion_con_metadatos(client, db, make_alert):
    rec = Recommendation(alert_id=make_alert().id, title="t", description="d", recommendation_type="monitoring_enhancement",
                         rec_metadata={"a": 1})
    db.add(rec)
    db.commit()
    for estado, nota in (("in_progress", "empezada"), ("completed", "hecha")):
        r = client.patch(f"/api/recommendations/{rec.id}/status", json={"status": estado, "notes": nota})
        assert r.status_code == 200, r.text
    meta = _releer(db, Recommendation, rec.id).rec_metadata
    assert meta["a"] == 1
    assert [h["notes"] for h in meta["status_history"]] == ["empezada", "hecha"]

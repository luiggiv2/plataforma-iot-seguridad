"""
Pruebas de la ruta activa v4-c: contrato de entrada, predictor, recomendador e
integridad de artefactos.

La prueba central es de EQUIVALENCIA. El fixture `fixtures/equivalencia_v4c.parquet`
lleva flujos crudos del extractor v4 y las predicciones que da, sobre esos mismos
flujos, la ruta de entrenamiento (`training_v4/evaluacion_final.Modelos`, con el
SQL de la caché). El backend, que recibe los flujos como JSON, debe reproducirlas:

- decisiones idénticas (regla OR, familia L2, rechazo, Isolation Forest);
- probabilidades iguales salvo el último bit (el Random Forest suma sus árboles
  en hilos, y el orden de la suma puede cambiar el último decimal).

Para regenerar el fixture, ver `fixtures/generar_fixture_v4c.py`.
"""

from __future__ import annotations

import json
import math
import shutil
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from app.config import settings
from app.ml.artifact_integrity import ArtifactIntegrityError, verify_artifacts
from app.ml.recomendador import ThresholdRecommender
from app.services.feature_contract import FeatureContractError
from app.services.feature_contract_v4 import SCHEMA_V4, apply_contract_v4

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "equivalencia_v4c.parquet"
MODELS = settings.ml_models_path

pytestmark = pytest.mark.skipif(
    not (MODELS / "models").is_dir(), reason=f"modelos v4-c no disponibles en {MODELS}"
)


@pytest.fixture(scope="module")
def predictor():
    from app.ml.predictor_v4 import PredictorV4
    return PredictorV4(MODELS)


@pytest.fixture(scope="module")
def fixture_df():
    return pd.read_parquet(FIXTURE)


def _flows(df: pd.DataFrame, stored) -> list:
    """Como los envía el emisor: un dict por flujo, NaN e infinito -> null."""
    out = []
    for row in df[list(stored)].itertuples(index=False):
        out.append({c: (None if (v is None or not math.isfinite(v)) else float(v))
                    for c, v in zip(stored, row)})
    return out


# ── equivalencia ─────────────────────────────────────────────────────────────

def test_equivalencia_exacta_con_la_ruta_de_entrenamiento(predictor, fixture_df):
    flows = _flows(fixture_df, predictor.spec.stored)
    res = apply_contract_v4(flows, predictor.spec, SCHEMA_V4)
    pr = predictor.predict(res.matrix)

    np.testing.assert_allclose(pr["p_rf"], fixture_df["ref_p_rf"], rtol=0, atol=1e-12)
    np.testing.assert_allclose(pr["p_lgb"], fixture_df["ref_p_lgb"], rtol=0, atol=1e-12)
    np.testing.assert_allclose(pr["l2_pmax"], fixture_df["ref_l2_pmax"], rtol=0, atol=1e-12)
    np.testing.assert_allclose(pr["if_score"], fixture_df["ref_if_score"], rtol=0, atol=1e-12)
    assert np.array_equal(pr["is_malicious"], fixture_df["ref_is_malicious"].to_numpy())
    assert np.array_equal(pr["l2_pred"].astype(int), fixture_df["ref_l2_pred"].to_numpy().astype(int))
    assert np.array_equal(pr["l2_rejected"], fixture_df["ref_rechazo"].to_numpy())
    assert np.array_equal(pr["if_anomaly"], fixture_df["ref_if_anomaly"].to_numpy())
    # el fixture cubre los dos lados de cada decisión
    assert 0 < fixture_df["ref_is_malicious"].sum() < len(fixture_df)
    assert fixture_df.loc[fixture_df.ref_is_malicious, "ref_rechazo"].sum() > 0


def test_configuracion_operativa_aplicada(predictor):
    assert predictor.th_rf == 0.5 and predictor.th_lgb == 0.5
    assert predictor.classes[0] == "DoS_DDoS" and len(predictor.classes) == 7
    assert abs(predictor.tau - 0.776198519789968) < 1e-15
    assert len(predictor.spec.stored) == 68 and len(predictor.spec.model_features) == 76


# ── contrato ─────────────────────────────────────────────────────────────────

def _un_flujo(predictor, fixture_df):
    return _flows(fixture_df.iloc[:1], predictor.spec.stored)[0]


def test_contrato_exige_la_version_del_extractor_v4(predictor, fixture_df):
    flow = _un_flujo(predictor, fixture_df)
    for version in (None, "cicflow_base_v1", "model87_v1"):
        with pytest.raises(FeatureContractError) as e:
            apply_contract_v4([flow], predictor.spec, version)
        assert e.value.to_dict()["supported_schemas"] == [SCHEMA_V4]


def test_contrato_informa_ausentes_y_desconocidas(predictor, fixture_df):
    flow = _un_flujo(predictor, fixture_df)
    del flow["Flow Duration"]
    flow["Total Fwd Packets"] = 3.0          # alias de CICFlowMeter: no se admite
    with pytest.raises(FeatureContractError) as e:
        apply_contract_v4([flow], predictor.spec, SCHEMA_V4)
    d = e.value.to_dict()
    assert d["missing_features"] == ["Flow Duration"]
    assert d["unexpected_features"] == ["Total Fwd Packets"]


def test_derivadas_del_cliente_se_recalculan(predictor, fixture_df):
    flow = _un_flujo(predictor, fixture_df)
    base = apply_contract_v4([flow], predictor.spec, SCHEMA_V4).matrix
    flow2 = dict(flow, flag_intensity=999.0, **{"Subflow Fwd Pkts": 7.0})
    res = apply_contract_v4([flow2], predictor.spec, SCHEMA_V4)
    assert np.array_equal(res.matrix, base, equal_nan=True)
    assert res.overridden_client_derived == ["flag_intensity"]
    assert res.ignored_columns == ["Subflow Fwd Pkts"]


def test_valores_no_finitos_y_protocolo_invalido(predictor, fixture_df):
    flow = _un_flujo(predictor, fixture_df)
    flow["Flow Byts/s"] = None
    flow["Protocol"] = None
    X = apply_contract_v4([flow], predictor.spec, SCHEMA_V4).matrix
    j = predictor.spec.stored.index("Flow Byts/s")
    assert math.isnan(X[0, j])
    assert X[0, predictor.spec.stored.index("Protocol")] == -1
    assert X.dtype == np.float32


# ── recomendador ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mal,total,accion", [
    (0, 10, None), (5, 10, "isolate"), (4, 10, "monitor"), (1, 1, "isolate"), (1, 3, "monitor"),
])
def test_regla_umbral(mal, total, accion):
    rec = ThresholdRecommender().recommend(mal, total)
    assert (rec["action"] if rec else None) == accion
    if rec:
        assert rec["executed"] is False and rec["requires_human_approval"] is True


# ── integridad ───────────────────────────────────────────────────────────────

def test_integridad_detecta_un_umbral_alterado(tmp_path):
    copia = tmp_path / "run"
    (copia / "models").mkdir(parents=True)
    manifest = json.loads((Path(__file__).resolve().parents[1] / "app" / "ml"
                           / "artifacts_manifest.json").read_text())
    for a in manifest["artifacts"]:
        shutil.copyfile(MODELS / a["relative_path"], copia / a["relative_path"])
    assert len(verify_artifacts(copia)) == 10
    th = json.loads((copia / "thresholds.json").read_text())
    th["l2_family"]["rechazo_prob_maxima"] = 0.5
    (copia / "thresholds.json").write_text(json.dumps(th))
    with pytest.raises(ArtifactIntegrityError):
        verify_artifacts(copia)

"""
Pruebas del contrato canónico de características (Fase 4B2).

Deterministas y sin modelos: se usa una lista `final_features` sintética que
imita la estructura real (columnas base + 8 derivadas + los 2 alias históricos).
No se carga ningún .joblib ni se ejecuta inferencia.
"""
import pandas as pd
import pytest

from app.services.feature_contract import (
    COMPAT_ZERO_FILL,
    DERIVED_FEATURES,
    SCHEMA_BASE,
    SCHEMA_MODEL87,
    FeatureContractError,
    apply_contract,
    engineer_features,
)

# ── Base sintética: las columnas que alimentan las 8 derivadas + Protocol/Duration
BASE_COLUMNS = [
    "Protocol", "Flow Duration",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts",
    "Fwd Pkts/s", "Bwd Pkts/s",
    "Pkt Len Std", "Pkt Len Mean",
    "Flow IAT Std", "Flow IAT Mean",
    "SYN Flag Cnt", "FIN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
    "ACK Flag Cnt", "ECE Flag Cnt", "CWE Flag Count",
    "Tot Fwd Pkts", "Flow Byts/s", "Flow Pkts/s",
    "Fwd Seg Size Avg", "Bwd Seg Size Avg",
]

#: Contrato sintético: base + derivadas + alias históricos.
FINAL_FEATURES = BASE_COLUMNS + list(DERIVED_FEATURES) + list(COMPAT_ZERO_FILL)


def _base_flow(**overrides):
    flow = {
        "Protocol": 6.0, "Flow Duration": 1000.0,
        "TotLen Fwd Pkts": 500.0, "TotLen Bwd Pkts": 300.0,
        "Fwd Pkts/s": 10.0, "Bwd Pkts/s": 4.0,
        "Pkt Len Std": 20.0, "Pkt Len Mean": 80.0,
        "Flow IAT Std": 50.0, "Flow IAT Mean": 200.0,
        "SYN Flag Cnt": 2.0, "FIN Flag Cnt": 1.0, "RST Flag Cnt": 3.0,
        "PSH Flag Cnt": 4.0, "ACK Flag Cnt": 9.0, "ECE Flag Cnt": 0.0,
        "CWE Flag Count": 0.0,
        "Tot Fwd Pkts": 7.0, "Flow Byts/s": 900.0, "Flow Pkts/s": 14.0,
        "Fwd Seg Size Avg": 71.0, "Bwd Seg Size Avg": 60.0,
    }
    flow.update(overrides)
    return flow


class TestBaseSchema:
    def test_base_produces_exactly_87_shape_in_metadata_order(self):
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        assert list(r.frame.columns) == FINAL_FEATURES
        assert r.frame.shape == (1, len(FINAL_FEATURES))
        assert r.schema_version == SCHEMA_BASE

    def test_all_eight_derived_are_computed(self):
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        assert sorted(r.derived_computed) == sorted(DERIVED_FEATURES)

    def test_protocol_and_flow_duration_are_preserved(self):
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        assert r.frame["Protocol"].iloc[0] == 6.0
        assert r.frame["Flow Duration"].iloc[0] == 1000.0

    def test_compat_aliases_are_zero_and_declared(self):
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        for alias in COMPAT_ZERO_FILL:
            assert r.frame[alias].iloc[0] == 0.0
        assert sorted(r.compat_zero_filled) == sorted(COMPAT_ZERO_FILL)
        # No es una ausencia silenciosa: queda declarada en el resumen
        assert r.summary()["compat_note"] is not None
        assert sorted(r.summary()["compat_zero_filled"]) == sorted(COMPAT_ZERO_FILL)

    def test_identifiers_and_target_are_dropped(self):
        flow = _base_flow()
        flow.update({"Src Port": 1234.0, "Dst Port": 80.0, "Label": 1.0})
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert list(r.frame.columns) == FINAL_FEATURES
        for c in ("Src Port", "Dst Port", "Label"):
            assert c in r.dropped_columns

    def test_client_supplied_derived_are_overridden(self):
        """Nunca confiar en una derivada calculada por el cliente."""
        flow = _base_flow()
        flow["syn_ack_ratio"] = 999999.0          # valor absurdo del cliente
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert "syn_ack_ratio" in r.overridden_client_derived
        # Recalculada: 2 / (9 + 1) = 0.2
        assert r.frame["syn_ack_ratio"].iloc[0] == pytest.approx(0.2)


class TestCanonicalFormulas:
    """Las ocho fórmulas, con los denominadores `+1` del entrenamiento."""

    def test_formulas_match_training_definition(self):
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        row = r.frame.iloc[0]
        assert row["fwd_bwd_byte_ratio"] == pytest.approx(500 / (300 + 1))
        assert row["fwd_bwd_pktrate_diff"] == pytest.approx(10 - 4)
        assert row["pkt_len_cv"] == pytest.approx(20 / (80 + 1))
        assert row["iat_variability"] == pytest.approx(50 / (200 + 1))
        assert row["flag_intensity"] == pytest.approx(2 + 1 + 3 + 4 + 9 + 0 + 0)
        assert row["syn_ack_ratio"] == pytest.approx(2 / (9 + 1))
        assert row["rst_rate"] == pytest.approx(3 / (7 + 1))
        assert row["bytes_per_pkt"] == pytest.approx(900 / (14 + 1))

    @pytest.mark.parametrize("field,feature,expected", [
        ("ACK Flag Cnt", "syn_ack_ratio", 2 / 1),          # ACK=0 -> /1, no 2e9
        ("TotLen Bwd Pkts", "fwd_bwd_byte_ratio", 500 / 1),
        ("Pkt Len Mean", "pkt_len_cv", 20 / 1),
        ("Flow IAT Mean", "iat_variability", 50 / 1),
        ("Tot Fwd Pkts", "rst_rate", 3 / 1),
        ("Flow Pkts/s", "bytes_per_pkt", 900 / 1),
    ])
    def test_zero_denominator_uses_plus_one_not_epsilon(self, field, feature, expected):
        """
        Con `+1e-9` un denominador nulo dispararía el valor a ~1e9, un outlier
        extremo frente a la escala con la que se ajustó el StandardScaler.
        """
        r = apply_contract([_base_flow(**{field: 0.0})], FINAL_FEATURES, SCHEMA_BASE)
        got = r.frame[feature].iloc[0]
        assert got == pytest.approx(expected)
        assert got < 1e6, "denominador epsilon reintroducido"

    def test_flag_intensity_requires_four_flags(self):
        df = pd.DataFrame([{"SYN Flag Cnt": 1.0, "ACK Flag Cnt": 1.0}])
        created = engineer_features(df)
        assert "flag_intensity" not in created

    def test_flag_intensity_is_a_sum_not_a_rate(self):
        """Los monitores la dividían por el total; la canónica no divide."""
        r = apply_contract([_base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        assert r.frame["flag_intensity"].iloc[0] == pytest.approx(19.0)


class TestBaseRejection:
    def test_missing_required_base_column_is_rejected(self):
        flow = _base_flow()
        del flow["Protocol"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert "Protocol" in exc.value.missing
        assert exc.value.required_schema == SCHEMA_BASE

    def test_missing_flow_duration_is_rejected(self):
        flow = _base_flow()
        del flow["Flow Duration"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert "Flow Duration" in exc.value.missing

    def test_incomplete_base_lists_missing_features(self):
        flow = _base_flow()
        del flow["Fwd Seg Size Avg"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert "Fwd Seg Size Avg" in exc.value.missing
        assert exc.value.to_dict()["error"] == "feature_contract_violation"

    def test_empty_dict_is_rejected(self):
        with pytest.raises(FeatureContractError):
            apply_contract([{}], FINAL_FEATURES, SCHEMA_BASE)

    def test_no_flows_is_rejected(self):
        with pytest.raises(FeatureContractError):
            apply_contract([], FINAL_FEATURES, SCHEMA_BASE)

    def test_unknown_schema_version_is_rejected(self):
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([_base_flow()], FINAL_FEATURES, "cicflow_base_v99")
        assert exc.value.required_schema == SCHEMA_BASE


class TestModel87Schema:
    def _full(self, **ov):
        f = {c: 1.0 for c in FINAL_FEATURES}
        f.update(ov)
        return f

    def test_accepts_exact_87_and_reorders(self):
        flow = self._full()
        shuffled = dict(reversed(list(flow.items())))
        r = apply_contract([shuffled], FINAL_FEATURES, SCHEMA_MODEL87)
        assert list(r.frame.columns) == FINAL_FEATURES
        assert r.schema_version == SCHEMA_MODEL87

    def test_does_not_recompute_derived(self):
        """model87_v1 confía en lo recibido: no reaplica feature engineering."""
        flow = self._full(syn_ack_ratio=0.4242)
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_MODEL87)
        assert r.frame["syn_ack_ratio"].iloc[0] == pytest.approx(0.4242)
        assert r.derived_computed == []

    def test_rejects_missing_features(self):
        flow = self._full()
        del flow["syn_ack_ratio"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, SCHEMA_MODEL87)
        assert "syn_ack_ratio" in exc.value.missing

    def test_reports_unexpected_features(self):
        flow = self._full(columna_inventada=1.0)
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_MODEL87)
        assert "columna_inventada" in r.dropped_columns
        assert list(r.frame.columns) == FINAL_FEATURES


class TestUnversionedRequests:
    def test_exact_87_is_accepted(self):
        flow = {c: 1.0 for c in FINAL_FEATURES}
        r = apply_contract([flow], FINAL_FEATURES, None)
        assert list(r.frame.columns) == FINAL_FEATURES
        assert r.schema_version == "unversioned_exact87"

    def test_partial_contract_is_rejected_with_required_version(self):
        flow = _base_flow()          # base, no las 87
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, None)
        assert exc.value.required_schema == SCHEMA_BASE
        assert exc.value.missing

    def test_empty_dict_cannot_yield_a_prediction(self):
        """Regresión: `{}` devolvía una predicción sobre 87 ceros."""
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([{}], FINAL_FEATURES, None)
        assert len(exc.value.missing) == len(FINAL_FEATURES)

    def test_extra_features_are_rejected_when_unversioned(self):
        flow = {c: 1.0 for c in FINAL_FEATURES}
        flow["sobrante"] = 1.0
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, None)
        assert "sobrante" in exc.value.unexpected


class TestBatchBehaviour:
    def test_multiple_flows_share_one_contract_summary(self):
        r = apply_contract([_base_flow(), _base_flow()], FINAL_FEATURES, SCHEMA_BASE)
        assert r.n_flows == 2
        assert r.frame.shape[0] == 2
        assert r.summary()["n_flows"] == 2

    def test_nan_and_inf_are_neutralised(self):
        r = apply_contract(
            [_base_flow(**{"Flow Byts/s": float("inf"), "Pkt Len Std": float("nan")})],
            FINAL_FEATURES, SCHEMA_BASE,
        )
        assert r.frame.isna().sum().sum() == 0
        assert not (r.frame.abs() == float("inf")).any().any()


# ══════════════════════════════════════════════════════════════════
# Correcciones de la revisión de 4B2
# ══════════════════════════════════════════════════════════════════

class TestPerFlowValidation:
    """Un lote se valida flujo a flujo: uno inválido rechaza el lote entero."""

    def _full(self):
        return {c: 1.0 for c in FINAL_FEATURES}

    def test_complete_plus_empty_is_rejected(self):
        """Regresión: [completo, {}] dejaba el segundo flujo como ceros."""
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([_base_flow(), {}], FINAL_FEATURES, SCHEMA_BASE)
        idx = [f["flow_index"] for f in exc.value.invalid_flows]
        assert idx == [1]
        assert exc.value.invalid_flows[0]["missing_features"]

    def test_complete_plus_partial_is_rejected(self):
        partial = _base_flow()
        del partial["ACK Flag Cnt"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([_base_flow(), partial], FINAL_FEATURES, SCHEMA_BASE)
        assert exc.value.invalid_flows[0]["flow_index"] == 1
        assert "ACK Flag Cnt" in exc.value.invalid_flows[0]["missing_features"]

    def test_two_flows_missing_different_columns_list_both_indices(self):
        a, b = _base_flow(), _base_flow()
        del a["Protocol"]
        del b["Flow Duration"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([a, _base_flow(), b], FINAL_FEATURES, SCHEMA_BASE)
        by_idx = {f["flow_index"]: f for f in exc.value.invalid_flows}
        assert sorted(by_idx) == [0, 2]
        assert "Protocol" in by_idx[0]["missing_features"]
        assert "Flow Duration" in by_idx[2]["missing_features"]

    def test_model87_second_flow_incomplete_is_rejected(self):
        bad = self._full()
        del bad["syn_ack_ratio"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([self._full(), bad], FINAL_FEATURES, SCHEMA_MODEL87)
        assert exc.value.invalid_flows[0]["flow_index"] == 1

    def test_unversioned_second_flow_incomplete_is_rejected(self):
        bad = self._full()
        del bad["Protocol"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([self._full(), bad], FINAL_FEATURES, None)
        assert exc.value.invalid_flows[0]["flow_index"] == 1

    def test_error_payload_carries_no_traffic_values(self):
        """El error expone nombres de columnas, nunca valores de tráfico."""
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([_base_flow(), {"Protocol": 6.0}], FINAL_FEATURES, SCHEMA_BASE)
        blob = repr(exc.value.to_dict())
        assert "6.0" not in blob and "flow_index" in blob


class TestAliasPolicy:
    """En cicflow_base_v1 los alias largos se ignoran y siempre valen 0."""

    def test_client_supplied_aliases_are_ignored_and_zeroed(self):
        flow = _base_flow()
        flow["Fwd Segment Size Avg"] = 12345.0
        flow["Bwd Segment Size Avg"] = 54321.0
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert r.frame["Fwd Segment Size Avg"].iloc[0] == 0.0
        assert r.frame["Bwd Segment Size Avg"].iloc[0] == 0.0
        assert sorted(r.ignored_client_aliases) == sorted(COMPAT_ZERO_FILL)
        assert sorted(r.compat_zero_filled) == sorted(COMPAT_ZERO_FILL)
        assert sorted(r.summary()["ignored_client_aliases"]) == sorted(COMPAT_ZERO_FILL)

    def test_model87_preserves_alias_values(self):
        flow = {c: 1.0 for c in FINAL_FEATURES}
        flow["Fwd Segment Size Avg"] = 7.5
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_MODEL87)
        assert r.frame["Fwd Segment Size Avg"].iloc[0] == pytest.approx(7.5)


class TestRealisticShape77to85to87:
    """Forma real del contrato: 77 base -> 85 tras derivar -> 87 alineadas."""

    @staticmethod
    def _contract77():
        padding = [f"Base Feature {i:02d}" for i in range(77 - len(BASE_COLUMNS))]
        base77 = BASE_COLUMNS + padding
        assert len(base77) == 77
        final87 = base77 + list(DERIVED_FEATURES) + list(COMPAT_ZERO_FILL)
        assert len(final87) == 87
        return base77, final87

    def test_shape_progression_is_exactly_77_85_87(self):
        base77, final87 = self._contract77()
        flow = _base_flow()
        for c in base77:
            flow.setdefault(c, 1.0)
        assert len(flow) == 77

        r = apply_contract([flow], final87, SCHEMA_BASE)
        assert len(r.derived_computed) == 8          # 77 + 8 = 85
        assert len(r.compat_zero_filled) == 2        # 85 + 2 = 87
        assert r.frame.shape == (1, 87)
        assert list(r.frame.columns) == final87      # orden exacto

    def test_missing_one_of_the_77_is_rejected(self):
        base77, final87 = self._contract77()
        flow = {c: 1.0 for c in base77}
        flow.update(_base_flow())
        del flow["Base Feature 00"]
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], final87, SCHEMA_BASE)
        assert "Base Feature 00" in exc.value.invalid_flows[0]["missing_features"]


class TestHeaderNormalization:
    def test_whitespace_is_stripped(self):
        flow = {f"  {k} ": v for k, v in _base_flow().items()}
        r = apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert r.frame.shape == (1, len(FINAL_FEATURES))

    def test_collision_is_rejected(self):
        """Dos nombres distintos que normalizan al mismo canónico -> error."""
        flow = _base_flow()
        flow["Protocol "] = 6.0          # colisiona con "Protocol" tras strip
        with pytest.raises(FeatureContractError) as exc:
            apply_contract([flow], FINAL_FEATURES, SCHEMA_BASE)
        assert "olision" in exc.value.message or exc.value.invalid_flows

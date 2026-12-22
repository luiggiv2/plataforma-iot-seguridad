"""Caché de filas v4-b: extractor v4 + etiquetas corregidas -> esquema de filas del pipeline."""
import copy

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from extractor_v4.contract import V3_DTYPES, V3_NAMES
from training_v4 import cache, cache_v3, guard, schema
from training_v4.iot23_v3 import obs_hash_sql

C = schema.get_contract("cicflow_v4b")


def _flows(n=4, capture="CAP"):
    rows = []
    for i in range(n):
        r = {k: ("" if t == "str" else 0) for k, t in V3_DTYPES.items()}
        r.update({"Capture ID": capture, "Flow ID": f"f{i}", "Src IP": "10.0.0.1", "Src Port": 1000 + i,
                  "Dst IP": "10.0.0.2", "Dst Port": 80, "Protocol": 6, "Flow Start Us": 1_700_000_000_000_000 + i * 60_000_000,
                  "Flow End Us": 1_700_000_000_000_000 + i * 60_000_000 + 1000, "Flow Duration": 1000.0,
                  "Tot Fwd Pkts": 2, "Tot Bwd Pkts": 1, "Fwd Pkt Len Max": 10.0, "Fwd Pkt Len Min": 0.0,
                  "Fwd Pkt Len Std": 7.0710678, "Init Fwd Win Byts": 512, "Init Bwd Win Byts": 256,
                  "is_single_packet": 0})
        rows.append(r)
    cols = {k: [r[k] for r in rows] for k in V3_NAMES}
    types = {"int": pa.int64(), "float": pa.float64(), "str": pa.string()}
    return pa.table({k: pa.array(v, type=types[V3_DTYPES[k]]) for k, v in cols.items()})


def _con():
    con = duckdb.connect()
    cache.register_taxonomy(con)
    return con


def test_iot23_union_por_obs_hash_excluye_sin_etiqueta_y_agrupa_por_captura(tmp_path):
    ext = tmp_path / "ext.parquet"
    pq.write_table(_flows(), ext)
    con = _con()
    lab = tmp_path / "lab.parquet"
    con.execute(f"""COPY (SELECT {obs_hash_sql('IoT-23')} AS obs_hash,
        CASE WHEN "Flow ID"='f0' THEN 'Benign' WHEN "Flow ID"='f1' THEN 'Malicious' WHEN "Flow ID"='f2' THEN 'Malicious' END AS label_corrected,
        CASE WHEN "Flow ID"='f0' THEN 'Benign' WHEN "Flow ID"='f1' THEN 'PartOfAHorizontalPortScan' WHEN "Flow ID"='f2' THEN '-' END AS detailed_corrected
        FROM '{ext}') TO '{lab}' (FORMAT parquet)""")
    out = tmp_path / "rows.parquet"
    con.execute(f"COPY ({cache_v3.build_select('IoT-23', str(ext), str(lab), 'pcapA', 'CTU-X', C)}) TO '{out}' (FORMAT parquet)")
    t = pq.read_table(out)
    assert t.schema.equals(cache.expected_arrow_schema(C), check_metadata=False)
    d = {r["src_port"]: r for r in t.to_pylist()}
    assert sorted(d) == [1000, 1001, 1002]                      # f3 sin etiqueta: fuera
    assert (d[1000]["l1"], d[1000]["l2_family"]) == (0, "__BENIGN__")
    assert (d[1001]["l1"], d[1001]["l2_family"]) == (1, "Reconnaissance")
    assert (d[1002]["l1"], d[1002]["l2_family"]) == (1, "__EXCLUDE_L2__")   # «Ataque no clasificado»
    assert {r["group_id"] for r in d.values()} == {"IoT-23|CTU-X"}
    assert {r["capture_id"] for r in d.values()} == {"IoT-23|CTU-X"}
    assert {r["source_file"] for r in d.values()} == {"pcapA"}
    assert d[1000]["ts"].year == 2023


def test_ciciot_union_por_fila_y_ventanas_de_5_min(tmp_path):
    ext = tmp_path / "ext.parquet"
    pq.write_table(_flows(n=8, capture="DDoS-SYN_Flood"), ext)
    lab = tmp_path / "lab.parquet"
    pq.write_table(pa.table({"fila": list(range(8)),
                             "label_corrected": ["Malicious"] * 7 + [None],
                             "detailed_corrected": ["DDoS-SYN_Flood"] * 7 + [None]}), lab)
    con = _con()
    rows = con.execute(f"SELECT * FROM ({cache_v3.build_select('CICIoT2023', str(ext), str(lab), 'DDoS-SYN_Flood', 'DDoS-SYN_Flood', C)})").fetchdf()
    assert len(rows) == 7 and set(rows.l2_family) == {"DoS_DDoS"}
    assert rows.group_id.nunique() == 2                         # 7 minutos de flujos -> dos ventanas de 5 min
    assert (rows.group_id == rows.capture_id).all()
    assert rows.group_id.str.startswith("CICIoT2023|DDoS-SYN_Flood|").all()


META = {"contract": "cicflow_base_v3", "contract_version": "3.1.0", "extractor_version": "4.1.0",
        "input": {"sha256": "x"}, "capture": {"read_whole_file": True},
        "flows": {"close_reasons": {"idle": 3}, "evictions": 0},
        "params": {"idle_timeout_s": 120.0, "active_timeout_s": 1800.0, "tcp_close": True, "tcp_close_linger_s": 1.0,
                   "activity_timeout_s": 5.0, "ddof": 1, "zero_duration_rates": "zero", "split_on_new_syn": False}}


def test_solo_acepta_cicflow_base_v3_sin_regla_de_syn():
    assert cache_v3.check_extract_meta(META, "a")["equivalence"] == "3.1.0"
    m = copy.deepcopy(META); m["contract_version"] = "3.0.0"; m["params"]["split_on_new_syn"] = True
    assert cache_v3.check_extract_meta(m, "a")["equivalence"] == "3.0.0 con regla sin efecto"
    m["flows"]["close_reasons"]["syn_reuse"] = 40
    with pytest.raises(cache_v3.V3CacheError):
        cache_v3.check_extract_meta(m, "a")
    m = copy.deepcopy(META); m["params"]["ddof"] = 0
    with pytest.raises(cache_v3.V3CacheError):
        cache_v3.check_extract_meta(m, "a")
    m = copy.deepcopy(META); m["capture"]["read_whole_file"] = False
    with pytest.raises(cache_v3.V3CacheError):
        cache_v3.check_extract_meta(m, "a")


def test_semantica_v3_comprobada(tmp_path):
    ext = tmp_path / "ok.parquet"
    pq.write_table(_flows(), ext)
    assert cache_v3.semantics_check(duckdb.connect(), str(ext))["max_rate_zero_duration"] == 0.0
    t = _flows().to_pandas()
    t.loc[0, "Flow Duration"] = 0.0
    t.loc[0, "Flow Pkts/s"] = 1e9                               # el defecto X4 del extractor viejo
    bad = tmp_path / "bad.parquet"
    pq.write_table(pa.Table.from_pandas(t, preserve_index=False), bad)
    with pytest.raises(cache_v3.V3CacheError):
        cache_v3.semantics_check(duckdb.connect(), str(bad))


def test_contrato_v4b_igual_a_v4a_en_caracteristicas_y_raiz_de_cache_acotada(tmp_path):
    a = schema.get_contract("cicflow_legacy_v4a")
    assert C.model_features == a.model_features and C.categorical == a.categorical
    assert C.sha256() != a.sha256()
    assert guard.resolve_cache_root("cache_v4/v4b") == (guard.CACHE_ROOT / "v4b").resolve()
    with pytest.raises(guard.WriteGuardError):
        guard.resolve_cache_root(tmp_path)


def test_uniq_recalcula_la_huella_con_el_contrato_y_funde_sin_ventanas(tmp_path, monkeypatch):
    from training_v4 import uniq
    monkeypatch.setenv("IOT_V4_EXTRA_WRITE_ROOT", str(tmp_path))
    ext = tmp_path / "ext.parquet"
    pq.write_table(_flows(n=2), ext)
    t = _flows(n=2).to_pandas()
    t.loc[1, "Init Fwd Win Byts"] = 1024                          # mismo flujo salvo la ventana TCP
    t.loc[1, ["Src Port", "Flow Start Us", "Flow End Us"]] = t.loc[0, ["Src Port", "Flow Start Us", "Flow End Us"]].to_numpy()
    pq.write_table(pa.Table.from_pandas(t, preserve_index=False), ext)
    con = _con()
    lab = tmp_path / "lab.parquet"
    con.execute(f"""COPY (SELECT {obs_hash_sql('IoT-23')} AS obs_hash, 'Benign' AS label_corrected,
        'Benign' AS detailed_corrected FROM '{ext}') TO '{lab}' (FORMAT parquet)""")
    rows = tmp_path / "rows.parquet"
    con.execute(f"COPY ({cache_v3.build_select('IoT-23', str(ext), str(lab), 'p', 'C', C)}) TO '{rows}' (FORMAT parquet)")
    a = uniq.build_one(con, rows, tmp_path / "u_v4b.parquet", C)
    b = uniq.build_one(con, rows, tmp_path / "u_sv.parquet", schema.get_contract("cicflow_v4b_sinventana"))
    assert (a["n_unique_cells"], a["n_rows"]) == (2, 2)
    assert (b["n_unique_cells"], b["n_rows"]) == (1, 2)
    same = duckdb.sql(f"SELECT count(*) FROM '{rows}' r JOIN '{tmp_path / 'u_v4b.parquet'}' u USING (feat_hash)").fetchone()[0]
    assert same == 2                                               # con el contrato de la caché, la huella no cambia

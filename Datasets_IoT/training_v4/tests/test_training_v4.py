"""
Pruebas del pipeline v4. Las siete primeras secciones corresponden, una a una, a los
defectos de v2 que este pipeline debe hacer imposibles.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib.util
import json
import os
from pathlib import Path

import duckdb
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from training_v4 import (cache, guard, lgbdata, manifest, metrics, preprocess, quotas, sampling, schema,
                         sources, splits, taxonomy, uniq)

from .conftest import CICIOT_FILES, simulate_flows, to_long_names

PKG = Path(__file__).resolve().parents[1]
MODULES = sorted(p for p in PKG.glob("*.py"))


def q(sql: str):
    return duckdb.connect().execute(sql).fetchdf()


def rows_sql(mini) -> str:
    return "read_parquet('" + str(mini["cache"] / "rows" / "*" / "*.parquet") + "')"


def sample(mini, part: str) -> pd.DataFrame:
    return pd.read_parquet(mini["run_dir"] / "sample" / f"{part}.parquet")


# ══ Defecto 1: carga ordenada que corta al llegar a la cuota ═════════════════

def test_d1_se_leen_todos_los_archivos(mini):
    n_csv = sum(mini["counts"].values())
    assert len(mini["stats"]) == n_csv
    assert mini["census"]["n_files"] == n_csv
    assert all(s["n_rows"] > 0 for s in mini["stats"])
    csv_rows = sum(len(pd.read_csv(p, usecols=["Label"])) for p in mini["data"].rglob("*.csv"))
    assert mini["census"]["n_rows_total"] == csv_rows


def test_d1_falta_un_archivo_y_aborta(mini, tmp_path):
    with pytest.raises(sources.SourceError):
        sources.discover(tmp_path)          # directorio sin los CSV declarados
    with pytest.raises(sources.SourceError):
        bad = dataclasses.replace(sources.SOURCES[sources.CICIOT], expected_csv=len(CICIOT_FILES) + 1)
        sources.discover(mini["data"], [bad])


def test_d1_la_cuota_no_corta_por_orden_alfabetico(mini):
    """El presupuesto de train (1.200) es menor que lo que hay en los primeros archivos, y aun
    así entran las familias del final del alfabeto que v2 nunca leyó."""
    rep = mini["sampling"]["partitions"]["train"]
    assert rep["n_vectors"] <= 1200
    files = set(rep["source_files"])
    groups = splits.load_assignment(mini["out"])
    train_groups = set(groups.loc[groups.partition == "train", "group_id"])
    expected = set()
    for name, _, det, _ in CICIOT_FILES:
        if det == "MITM-ArpSpoofing":
            continue                        # no observable: fuera por diseño
        if any(g.startswith(f"CICIoT2023|{name}|") for g in train_groups):
            expected.add(f"CICIoT2023/{name}")
    assert expected <= files
    assert {"CICIoT2023/XSS", "CICIoT2023/SqlInjection", "CICIoT2023/Recon-PortScan",
            "CICIoT2023/Mirai-greeth_flood"} <= files
    tr = sample(mini, "train")
    assert {"DoS_DDoS", "Reconnaissance", "Exploit_Injection", "Malware_C2"} <= set(tr.l2_family)
    assert set(tr.dataset) == {sources.CICIOT, sources.IOT23, sources.UNSW}


def test_d1_no_hay_corte_por_filas_en_el_codigo():
    """Ningún módulo recorre archivos y retorna al alcanzar un máximo de filas."""
    for p in MODULES:
        src = p.read_text()
        assert "max_rows_total" not in src and "rows_per_dir" not in src, p.name


# ══ Defecto 2: concatenar antes de renombrar ═════════════════════════════════

def test_d2_unsw_conserva_sus_valores_reales(mini):
    csv = pd.read_csv(mini["data"] / "CICUNSW-NB15" / "CICFlowMeter_out.csv")
    assert "Total Fwd Packet" in csv.columns and "Tot Fwd Pkts" not in csv.columns
    got = q(f"""SELECT count(*) n, sum("Tot Fwd Pkts") a, sum("TotLen Fwd Pkts") b, sum("Fwd Header Len") c,
                sum("ACK Flag Cnt") d, sum("Pkt Len Max") e,
                sum(("Tot Fwd Pkts" IS NULL OR "Pkt Len Mean" IS NULL OR "Flow IAT Mean" IS NULL)::INT) n_null
                FROM {rows_sql(mini)} WHERE dataset = 'CIC-UNSW-NB15'""").iloc[0]
    assert got.n == len(csv) and got.n_null == 0
    assert got.a == csv["Total Fwd Packet"].sum()
    assert got.b == pytest.approx(csv["Total Length of Fwd Packet"].sum())
    assert got.c == csv["Fwd Header Length"].sum()
    assert got.d == csv["ACK Flag Count"].sum()
    assert got.e == pytest.approx(csv["Packet Length Max"].sum())


def test_d2_reproduccion_del_bug_de_v2():
    """Con `Total Fwd Packet = [999, 888]` en la fuente B, v2 devolvía la mediana de A (15)."""
    a, _ = simulate_flows(5, 1, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    b, _ = simulate_flows(2, 2, schema.EXTRACTOR_JAVA, "Benign", "Benign", "2015-01-22 07:00:00")
    a["Tot Fwd Pkts"] = [10, 15, 15, 15, 20]
    b["Tot Fwd Pkts"] = [999, 888]
    out = schema.concat_sources({"A": a, "B": to_long_names(b)})
    assert out.loc[out.dataset == "B", "Tot Fwd Pkts"].tolist() == [999, 888]
    assert not out.columns.duplicated().any()
    assert out[list(schema.BASE_COLUMNS_77)].notna().all().all()


def test_d2_un_frame_con_columnas_duplicadas_se_rechaza():
    a, _ = simulate_flows(3, 1, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    dup = pd.concat([a, a[["Tot Fwd Pkts"]]], axis=1)
    with pytest.raises(schema.SchemaError):
        schema.normalize_source_frame(dup)


def test_d2_falta_una_columna_base_y_aborta():
    a, _ = simulate_flows(3, 1, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    with pytest.raises(schema.SchemaError):
        schema.resolve_header(list(a.drop(columns=["Flow IAT Std"]).columns))


def test_d2_la_cache_solo_une_parquet_canonico():
    """`cache.py` no usa pandas.concat: cada CSV se normaliza en su propia consulta."""
    tree = ast.parse((PKG / "cache.py").read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == "concat"]
    assert not calls


# ══ Defecto 3: alias Segment Size ════════════════════════════════════════════

def test_d3_no_existen_columnas_alias_en_el_modelo():
    c = schema.get_contract()
    assert not [f for f in c.model_features if "Segment Size" in f]
    assert "Fwd Seg Size Avg" in c.model_features and "Bwd Seg Size Avg" in c.model_features
    assert not set(schema.ALIAS_TO_CANONICAL) & set(c.model_features)
    assert len(c.model_features) == 76 == len(set(c.model_features))


def test_d3_segment_size_de_unsw_tiene_sus_valores(mini):
    csv = pd.read_csv(mini["data"] / "CICUNSW-NB15" / "CICFlowMeter_out.csv")
    assert "Fwd Segment Size Avg" in csv.columns and "Fwd Seg Size Avg" not in csv.columns
    got = q(f"""SELECT sum("Fwd Seg Size Avg") s, stddev("Fwd Seg Size Avg") sd, sum("Bwd Seg Size Avg") b,
                count(DISTINCT "Fwd Seg Size Avg") k FROM {rows_sql(mini)} WHERE dataset = 'CIC-UNSW-NB15'""").iloc[0]
    assert got.s == pytest.approx(csv["Fwd Segment Size Avg"].sum(), rel=1e-5)
    assert got.b == pytest.approx(csv["Bwd Segment Size Avg"].sum(), rel=1e-5)
    assert got.sd > 0 and got.k > 50          # ni constante ni mediana
    names = pq.read_schema(next((mini["cache"] / "rows").glob("*/*.parquet"))).names
    assert not [n for n in names if "Segment Size" in n]


def test_d3_ambas_formas_presentes_se_funden():
    a, _ = simulate_flows(4, 1, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    a["Fwd Segment Size Avg"] = [1.0, np.nan, 3.0, np.nan]
    a["Fwd Seg Size Avg"] = [np.nan, 2.0, np.nan, 4.0]
    out = schema.normalize_source_frame(a)
    assert out["Fwd Seg Size Avg"].tolist() == [1.0, 2.0, 3.0, 4.0]
    assert "Fwd Segment Size Avg" not in out.columns
    assert "COALESCE" in schema.sql_normalize(list(a.columns))


# ══ Defecto 4: early stopping sobre test, imputación/dedup antes del split, split por flujo ══

def _names(node) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | \
           {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}


def test_d4_numero_de_arboles_se_elige_dentro_de_train():
    """El ajuste final no para con ninguna partición externa; la CV solo evalúa pliegues de train."""
    tree = ast.parse((PKG / "train.py").read_text())
    trains = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr == "train" and getattr(n.func.value, "id", "") == "lgb"]
    assert trains, "no se encontró lgb.train"
    for call in trains:
        kw = {k.arg: k.value for k in call.keywords}
        assert "valid_sets" not in kw and "callbacks" not in kw
    assert "early_stopping" not in _names(tree)
    valids = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr == "add_valid"]
    assert valids and all(_names(c.args[0]) == {"dholdout"} for c in valids)
    fit = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "fit_lgb")
    assert not [a.arg for a in fit.args.args + fit.args.kwonlyargs if "val" in a.arg.lower()]
    for p in MODULES:
        if p.name in ("splits.py", "guard.py"):
            continue
        t = ast.parse(p.read_text())
        if p.name == "evaluacion_final.py":
            # La evaluación final única (plan aprobado el 2026-12-01) es el único módulo que abre el
            # test, y solo una vez, dentro de `cmd_predecir`.
            calls = [(f.name, n) for f in ast.walk(t) if isinstance(f, ast.FunctionDef) for n in ast.walk(f)
                     if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == "open_sealed_test"]
            assert [c[0] for c in calls] == ["cmd_predecir"], f"{p.name}: {calls}"
            continue
        bad = [n for n in _names(t) if n.lower() in ("x_test", "y_test", "test_path", "open_sealed_test")]
        assert not bad, f"{p.name}: {bad}"


def test_d4_el_test_esta_sellado(mini):
    with pytest.raises(splits.SealedTestError):
        splits.partition_groups(mini["out"], "test")
    with pytest.raises(splits.SealedTestError):
        sampling.run(mini["cfg"], mini["cache"], mini["out"], mini["run_dir"] / "x", threads=1,
                     memory_limit="1GB", log=lambda *_: None, partitions=("test",))
    seal = json.loads((splits.split_dir(mini["out"]) / "test_seal.json").read_text())
    assert len(seal["sha256"]) == 64
    assert "v3" in seal["declaration"]


def test_d4_abrir_el_test_deja_centinela_y_solo_una_vez(mini, tmp_path):
    import shutil
    out = tmp_path / "output_v4"
    shutil.copytree(mini["out"], out)
    old = os.environ["IOT_V4_EXTRA_WRITE_ROOT"]
    try:
        g = splits.open_sealed_test(out, "prueba")
        assert g and (splits.split_dir(out) / "TEST_CONSUMED.json").exists()
        with pytest.raises(splits.SealedTestError):
            splits.open_sealed_test(out, "segunda vez")
    finally:
        os.environ["IOT_V4_EXTRA_WRITE_ROOT"] = old


def test_d4_sello_detecta_alteracion(mini, tmp_path):
    import shutil
    out = tmp_path / "output_v4"
    shutil.copytree(mini["out"], out)
    gp = splits.split_dir(out) / "groups.parquet"
    g = pd.read_parquet(gp)
    i = g.index[g.partition == "train"][0]
    g.loc[i, "partition"] = "test"
    g.to_parquet(gp, index=False)
    with pytest.raises(splits.SealedTestError):
        splits.open_sealed_test(out, "alterado")


def test_d4_sello_v2_detecta_cambio_de_etiqueta_en_la_cache(mini, tmp_path):
    import shutil
    out, cache_copy = tmp_path / "output_v4", tmp_path / "cache"
    shutil.copytree(mini["out"], out)
    shutil.copytree(mini["cache"], cache_copy)
    d = splits.split_dir(out)
    rep = json.loads((d / "split_report.json").read_text())
    rep["cache_root"] = str(cache_copy)
    (d / "split_report.json").write_text(json.dumps(rep))
    assert json.loads((d / "test_seal.json").read_text())["seal_version"] == splits.SEAL_VERSION
    test_groups = set(splits.load_assignment(out).query("partition == 'test'").group_id)
    for f in sorted((cache_copy / "uniq").glob("*/*.parquet")):     # una etiqueta de test cambia; nada más
        t = pd.read_parquet(f)
        idx = t.index[t.group_id.isin(test_groups) & (t.l1 == 0)]
        if len(idx):
            t.loc[idx[0], ["l1", "l2_family"]] = [1, "Reconnaissance"]
            pq.write_table(pa.Table.from_pandas(t, schema=pq.read_schema(f), preserve_index=False), f)
            break
    else:
        pytest.skip("el mini dataset no tiene benigno en test")
    with pytest.raises(splits.SealedTestError, match="cambió desde el sello"):
        splits.open_sealed_test(out, "etiqueta alterada")
    seal = json.loads((d / "test_seal.json").read_text())
    seal["seal_version"] = 1
    (d / "test_seal.json").write_text(json.dumps(seal))
    with pytest.raises(splits.SealedTestError, match="no cubre las etiquetas"):
        splits.open_sealed_test(out, "sello viejo")


def test_d4_particion_por_grupos_sin_solapamiento(mini):
    g = splits.load_assignment(mini["out"])
    assert set(g.partition) == {"train", "validation", "test"}
    assert g.groupby("group_id").partition.nunique().max() == 1
    assert g.groupby("capture_id").partition.nunique().max() == 1
    assert g.groupby("component_id").partition.nunique().max() == 1
    con = duckdb.connect()
    con.register("g", g[["group_id", "partition"]].drop_duplicates())
    cross = con.execute(f"""SELECT count(*) FROM (SELECT obs_hash FROM {rows_sql(mini)} r JOIN g USING (group_id)
                            WHERE l1 >= 0 GROUP BY obs_hash HAVING count(DISTINCT partition) > 1)""").fetchone()[0]
    assert cross == 0
    # telnet.csv es subconjunto exacto de CTU-Capture-0: mismo componente
    comp = dict(zip(g.group_id, g.component_id))
    assert comp["IoT-23|telnet"] == comp["IoT-23|CTU-Capture-0"]
    assert mini["split"]["n_shared_observations"] >= 100


def test_d4_las_muestras_no_cruzan_particiones(mini):
    g = splits.load_assignment(mini["out"]).drop_duplicates("group_id").set_index("group_id").partition
    tr, va = sample(mini, "train"), sample(mini, "validation")
    assert set(g.loc[tr.group_id]) == {"train"}
    assert set(g.loc[va.group_id]) == {"validation"}
    cells = pd.read_parquet(mini["run_dir"] / "sample" / "train_cells.parquet")
    assert set(g.loc[cells.group_id]) == {"train"}


def test_d4_verify_aborta_si_un_grupo_cruza():
    ga = pd.DataFrame({"group_id": ["a", "a", "b", "c"], "capture_id": ["a", "a", "b", "c"],
                       "partition": ["train", "test", "validation", "test"]})
    with pytest.raises(splits.SplitError):
        splits.verify(ga, [])
    ok = pd.DataFrame({"group_id": ["a", "b", "c"], "capture_id": ["a", "b", "c"],
                       "partition": ["train", "validation", "test"]})
    with pytest.raises(splits.SplitError):
        splits.verify(ok, [{"groups": ["a", "b"], "n_obs": 3}])     # observación compartida entre particiones
    assert not splits.verify(ok, [])["failures"]


def test_d4_el_grupo_no_usa_etiquetas():
    from training_v4 import grouping
    for strategy, kw in (("capture", {}), ("file_window", {}), ("session_window", {"boundaries": ["2015-01-22 07:00:00"]})):
        expr = grouping.sql_group_id("D", "f", strategy, 5, **kw)
        assert not any(tok in expr for tok in grouping.FORBIDDEN_IN_GROUP)
    src = (PKG / "grouping.py").read_text().split("FORBIDDEN_IN_GROUP")[-1]
    assert "Label" not in src.split("def sql_timestamp")[1]


def test_d4_preprocesador_solo_se_ajusta_con_train():
    pre = preprocess.PreprocessorV4()
    rng = np.random.default_rng(0)
    A = rng.normal(10, 1, size=(200, 76)).astype(np.float32)
    A[:, 0] = 6
    with pytest.raises(ValueError):
        pre.fit(A, partition="validation")
    with pytest.raises(ValueError):
        pre.fit(A, partition="test")
    with pytest.raises(RuntimeError):
        pre.transform(A)
    pre.fit(A, partition="train")
    B = np.full((5, 76), 1000.0, dtype=np.float32)
    B[:, 0] = 17
    B[0, 5] = np.nan
    B[1, 7] = np.inf
    out = pre.transform(B)
    assert out[0, 5] == pytest.approx(np.median(A[:, 5]), rel=1e-5)     # mediana de train, no de B
    assert out[1, 7] == pytest.approx(np.median(A[:, 7]), rel=1e-5)
    assert np.isnan(B[0, 5])                                           # transform no reajusta ni muta


def test_d4_protocol_nunca_se_imputa_por_mediana():
    pre = preprocess.PreprocessorV4()
    A = np.ones((50, 76), dtype=np.float32)
    A[:, 0] = np.array([6] * 40 + [17] * 10)
    pre.fit(A, partition="train")
    B = np.ones((3, 76), dtype=np.float32)
    B[:, 0] = [np.nan, 999, 17]
    out = pre.transform(B)
    assert out[:, 0].tolist() == [schema.PROTOCOL_SENTINEL, schema.PROTOCOL_SENTINEL, 17]
    assert "Protocol" in schema.get_contract().categorical


def test_d4_la_deduplicacion_no_cruza_particiones(mini):
    """Un vector presente en un grupo de train y en otro de validation queda en los dos, marcado."""
    va = sample(mini, "validation")
    assert "seen_in_train" in va.columns and va.seen_in_train.dtype == bool
    g = splits.load_assignment(mini["out"]).drop_duplicates("group_id")
    con = duckdb.connect()
    con.register("g", g[["group_id", "partition"]])
    u = "read_parquet('" + str(mini["cache"] / "uniq" / "*" / "*.parquet") + "')"
    train_h = set(con.execute(f"SELECT DISTINCT feat_hash FROM {u} JOIN g USING (group_id) WHERE partition='train'").fetchdf().feat_hash)
    assert (va.feat_hash.isin(train_h) == va.seen_in_train).all()
    # dentro de validation la unidad es (grupo, vector): no se colapsa entre grupos
    assert not va.duplicated(["group_id", "l1", "l2_fine", "feat_hash"]).any()


# ══ Defecto 5: taxonomía get(x, x) ═══════════════════════════════════════════

def test_d5_etiqueta_desconocida_aborta():
    for bad in ("Okiru2", "NuevoAtaque", "benign", ""):
        with pytest.raises(taxonomy.TaxonomyError):
            taxonomy.map_detailed_label(bad)
    with pytest.raises(taxonomy.TaxonomyError):
        taxonomy.map_binary_label("Sospechoso")
    with pytest.raises(taxonomy.TaxonomyError):
        taxonomy.validate_universe({"DDoS", "Heartbleed"})


def test_d5_ninguna_clase_del_modelo_es_una_etiqueta_cruda(mini):
    allowed = set(taxonomy.L2_FAMILIES) | set(taxonomy.SENTINELS)
    assert {v[0] for v in taxonomy.TAXONOMY.values()} <= allowed
    fams = set(q(f"SELECT DISTINCT l2_family FROM {rows_sql(mini)}").l2_family)
    assert fams <= allowed
    assert not {"Okiru", "C&C-HeartBeat", "Attack"} & fams


def test_d5_la_cache_aborta_con_etiqueta_desconocida(mini, tmp_path):
    df, _ = simulate_flows(40, 9, schema.EXTRACTOR_PYTHON, "Malicious", "Heartbleed", "2022-01-01 00:00:00")
    csv = tmp_path / "Raro.csv"
    df.to_csv(csv, index=False)
    out = tmp_path / "cache"
    con = cache.connect(out / "tmp", 1, "1GB")
    cache.register_taxonomy(con)
    entry = {"dataset": sources.CICIOT, "path": str(csv), "stem": "Raro", "size_bytes": 1}
    with pytest.raises(taxonomy.TaxonomyError) as e:
        cache.build_one(con, entry, out, schema.get_contract())
    assert "Heartbleed" in str(e.value)
    assert not list((out / "rows").rglob("*.parquet"))          # no queda ningún Parquet a medias


def test_d5_no_hay_get_x_x_en_el_codigo():
    for p in MODULES:
        for n in ast.walk(ast.parse(p.read_text())):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
                    and len(n.args) == 2 and ast.dump(n.args[0]) == ast.dump(n.args[1])):
                pytest.fail(f"{p.name}:{n.lineno} usa .get(x, x)")


def test_d5_decisiones_de_taxonomia_declaradas():
    m = taxonomy.map_detailed_label
    assert m("Generic")[0] == taxonomy.EXCLUDE_L2 and m("Generic")[0] != "Fuzzing"
    assert m("DictionaryBruteForce")[0] == "BruteForce"
    assert m("DNS_Spoofing")[0] == "Spoofing_MITM"
    assert m("MITM-ArpSpoofing")[0] == taxonomy.NOT_OBSERVABLE
    assert m("Attack")[0] == taxonomy.EXCLUDE_L2
    assert m("C&C-PartOfAHorizontalPortScan") == ("Reconnaissance", "PortScan")
    assert taxonomy.map_row("-", "-") == (taxonomy.L1_INVALID, taxonomy.INVALID, taxonomy.INVALID)
    assert taxonomy.map_row("Benign", "-")[0] == taxonomy.L1_BENIGN
    assert taxonomy.map_row("Benign", "DDoS")[0] == taxonomy.L1_INVALID       # contradicción
    assert taxonomy.map_row("Malicious", "Benign")[0] == taxonomy.L1_INVALID
    for k in ("Generic", "DictionaryBruteForce", "MITM-ArpSpoofing", "DNS_Spoofing"):
        assert k in taxonomy.DOUBTFUL


def test_d5_nivel_fino_solo_con_dos_fuentes():
    counts = [
        {"dataset": "A", "l2_family": "Reconnaissance", "l2_fine": "PortScan", "n": 10},
        {"dataset": "B", "l2_family": "Reconnaissance", "l2_fine": "PortScan", "n": 10},
        {"dataset": "A", "l2_family": "Reconnaissance", "l2_fine": "HostDiscovery", "n": 10},
        {"dataset": "A", "l2_family": "DoS_DDoS", "l2_fine": "Flood_Generic", "n": 10},
        {"dataset": "B", "l2_family": "DoS_DDoS", "l2_fine": "Flood_Generic", "n": 10},
        {"dataset": "B", "l2_family": "Fuzzing", "l2_fine": "Fuzzers", "n": 10},
    ]
    s = taxonomy.supported_fine_classes(counts)
    assert list(s["supported_fine"]) == ["Reconnaissance/PortScan"]
    assert s["single_source_families"] == ["Fuzzing"]
    assert taxonomy.fine_label("Reconnaissance", "PortScan", s) == "Reconnaissance/PortScan"
    assert taxonomy.fine_label("Reconnaissance", "HostDiscovery", s) == "Reconnaissance/otros"
    assert taxonomy.fine_label("DoS_DDoS", "Flood_Generic", s) == "DoS_DDoS/otros"


def test_d5_sql_y_python_mapean_igual(mini):
    df = q(f"SELECT DISTINCT label_raw, detailed_raw, l1, l2_family, l2_fine FROM {rows_sql(mini)}")
    assert len(df) > 10
    for r in df.itertuples():
        assert taxonomy.map_row(r.label_raw, r.detailed_raw) == (r.l1, r.l2_family, r.l2_fine)
    assert (df.l1 == -1).any()                # las filas con Label="-" existen y quedan marcadas


# ══ Defecto 6: Isolation Forest de L2 sin clase normal ═══════════════════════

@pytest.fixture(scope="session")
def trained(mini):
    from training_v4 import probe, train
    odir = mini["out"] / "runs" / "mini"
    doc = train.run(mini["cfg"], mini["run_dir"] / "sample", odir, log=lambda *_: None)
    pr = probe.run(mini["cfg"], mini["run_dir"] / "sample", odir, log=lambda *_: None)
    return {"doc": doc, "odir": odir, "probe": pr}


def test_d6_isolation_forest_solo_benigno_y_solo_en_l1(mini, trained):
    models = {p.name for p in (trained["odir"] / "models").iterdir()}
    assert "l1_iforest.joblib" in models
    assert not [m for m in models if "iforest" in m and "l2" in m]
    n_benign_train = int((sample(mini, "train").l1 == 0).sum())
    assert 0 < trained["doc"]["resources"]["l1_iforest"]["n_train_benign"] <= n_benign_train
    tree = ast.parse((PKG / "train.py").read_text())
    ctor = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "IsolationForest"]
    assert len(ctor) == 1, "debe existir un único Isolation Forest (L1)"
    fits = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == "fit" and getattr(n.func.value, "id", "") == "iforest"]
    assert len(fits) == 1 and "benign_rows" in _names(fits[0])
    src = (PKG / "train.py").read_text()
    assert 'assert (y_if == 0).all()' in src


# ══ Defecto 7: esquema de Parquet inferido del primer chunk ═════════════════

def test_d7_esquema_parquet_explicito_e_identico(mini):
    want = cache.expected_arrow_schema(schema.get_contract())
    files = sorted((mini["cache"] / "rows").glob("*/*.parquet"))
    assert len(files) == sum(mini["counts"].values())
    for f in files:
        assert pq.read_schema(f).equals(want, check_metadata=False), f.name
    # los CSV de origen SÍ difieren en tipos (entero frente a decimal)
    a = pd.read_csv(mini["data"] / "cciot2023_cicflow_labeled" / "BenignTraffic.csv", nrows=50)
    b = pd.read_csv(mini["data"] / "cciot2023_cicflow_labeled" / "BenignTraffic1.csv", nrows=50)
    assert a["TotLen Fwd Pkts"].dtype != b["TotLen Fwd Pkts"].dtype
    assert str(want.field("Protocol").type) == "int16"
    assert str(want.field("TotLen Fwd Pkts").type) == "float"
    wu = uniq.expected_arrow_schema(schema.get_contract())
    for f in (mini["cache"] / "uniq").glob("*/*.parquet"):
        assert pq.read_schema(f).equals(wu, check_metadata=False), f.name


def test_d7_valores_no_numericos_no_rompen_el_esquema(mini, tmp_path):
    df, _ = simulate_flows(60, 3, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    df = df.astype(object)
    df.loc[0, "Flow Byts/s"] = "Infinity"
    df.loc[1, "Flow Pkts/s"] = "NaN"
    df.loc[2, "Pkt Len Mean"] = "basura"
    csv = tmp_path / "Sucio.csv"
    df.to_csv(csv, index=False)
    out = tmp_path / "cache"
    con = cache.connect(out / "tmp", 1, "1GB")
    cache.register_taxonomy(con)
    st = cache.build_one(con, {"dataset": sources.CICIOT, "path": str(csv), "stem": "Sucio", "size_bytes": 1},
                         out, schema.get_contract())
    assert st["n_rows"] == 60
    t = pq.read_table(out / "rows" / sources.CICIOT / "Sucio.parquet")
    assert t.schema.equals(cache.expected_arrow_schema(schema.get_contract()), check_metadata=False)
    assert st["columns"]["Pkt Len Mean"]["nulls"] == 1
    assert np.isfinite(st["columns"]["Flow Byts/s"]["max"])


# ══ Post-proceso v4-a y huella de extractor ══════════════════════════════════

def test_postproceso_duracion_cero(mini):
    r = q(f"""SELECT sum(("Flow Duration" = 0)::INT) n0,
              max(CASE WHEN "Flow Duration" = 0 THEN greatest("Flow Byts/s", "Flow Pkts/s", "Fwd Pkts/s", "Bwd Pkts/s") END) mx,
              max("Flow Pkts/s") overall, sum(is_single_packet) singles,
              sum((is_single_packet = 1 AND "Tot Fwd Pkts" + "Tot Bwd Pkts" <> 1)::INT) bad
              FROM {rows_sql(mini)}""").iloc[0]
    assert r.n0 > 0 and r.mx == 0 and r.singles > 0 and r.bad == 0
    assert r.overall < 1e8          # ya no hay tasas de 1e9-1e11
    raw = pd.read_csv(mini["data"] / "cciot2023_cicflow_labeled" / "XSS.csv")
    assert raw.loc[raw["Flow Duration"] == 0, "Flow Pkts/s"].max() >= 1e9


def test_postproceso_std_muestral(mini):
    """La std convertida coincide con np.std(ddof=1) de los paquetes simulados, en las dos semánticas."""
    for ds, folder, name in ((sources.CICIOT, "cciot2023_cicflow_labeled", "Recon-PortScan"),
                             (sources.UNSW, "CICUNSW-NB15", "CICFlowMeter_out")):
        raw = pd.read_csv(mini["data"] / folder / f"{name}.csv")
        ex = sources.SOURCES[ds].extractor
        norm = schema.normalize_source_frame(raw)
        post = schema.postprocess_v4a(norm, ex)
        truth = pd.DataFrame([mini["truth"][f] for f in norm["Flow ID"]])
        assert np.allclose(post["Fwd Pkt Len Std"], truth.fwd_std_sample, rtol=1e-9, atol=1e-9)
        assert np.allclose(post["Pkt Len Std"], truth.all_std_sample, rtol=1e-9, atol=1e-9)
        assert np.allclose(post["Flow IAT Std"], truth.flow_iat_std_sample, rtol=1e-6, atol=1e-3)
        if ex == schema.EXTRACTOR_PYTHON:
            two = (norm["Tot Fwd Pkts"] == 2) & (norm["Fwd Pkt Len Max"] > norm["Fwd Pkt Len Min"])
            assert two.sum() > 5
            ratio = post.loc[two, "Fwd Pkt Len Std"] / (norm.loc[two, "Fwd Pkt Len Max"] - norm.loc[two, "Fwd Pkt Len Min"])
            assert np.allclose(ratio, 2 ** -0.5)


def test_postproceso_sql_igual_que_pandas(mini):
    c = schema.get_contract()
    for ds, folder, name in ((sources.CICIOT, "cciot2023_cicflow_labeled", "DDoS-SYN_Flood"),
                             (sources.UNSW, "CICUNSW-NB15", "CICFlowMeter_out")):
        raw = pd.read_csv(mini["data"] / folder / f"{name}.csv")
        post = schema.postprocess_v4a(schema.normalize_source_frame(raw), sources.SOURCES[ds].extractor)
        cols = ", ".join(f'sum("{f}") AS "{f}"' for f in c.stored_features)
        got = q(f"SELECT {cols} FROM {rows_sql(mini)} WHERE dataset = '{ds}' AND source_file = '{name}'").iloc[0]
        for f in c.stored_features:
            assert got[f] == pytest.approx(post[f].astype(np.float32).sum(), rel=2e-4, abs=1e-2), f


def test_postproceso_ventana_inicial_y_columnas_retiradas(mini):
    c = schema.get_contract()
    assert not set(schema.BULK_COLUMNS + schema.SUBFLOW_COLUMNS) & set(c.model_features)
    assert set(c.dropped) == set(schema.BULK_COLUMNS + schema.SUBFLOW_COLUMNS)
    r = q(f"""SELECT dataset, min(CASE WHEN "Protocol" <> 6 THEN "Init Fwd Win Byts" END) a,
              max(CASE WHEN "Protocol" <> 6 THEN "Init Fwd Win Byts" END) b FROM {rows_sql(mini)} GROUP BY dataset""")
    assert (r.a == -1).all() and (r.b == -1).all()


def test_huella_de_extractor(mini, tmp_path):
    fp = {s["dataset"]: s["fingerprint"]["measured_extractor"] for s in mini["stats"] if s["n_rows"] > 300}
    assert fp[sources.CICIOT] == schema.EXTRACTOR_PYTHON
    assert fp[sources.UNSW] == schema.EXTRACTOR_JAVA
    # un CSV con semántica Java declarado como Python se rechaza
    df, _ = simulate_flows(400, 5, schema.EXTRACTOR_JAVA, "Benign", "Benign", "2022-01-01 00:00:00")
    csv = tmp_path / "Mentira.csv"
    df.to_csv(csv, index=False)
    con = cache.connect(tmp_path / "c" / "tmp", 1, "1GB")
    cache.register_taxonomy(con)
    with pytest.raises(schema.SchemaError):
        cache.build_one(con, {"dataset": sources.CICIOT, "path": str(csv), "stem": "Mentira", "size_bytes": 1},
                        tmp_path / "c", schema.get_contract())


def test_contrato_enchufable_por_version():
    assert schema.DEFAULT_CONTRACT in schema.CONTRACTS
    with pytest.raises(schema.SchemaError):
        schema.get_contract("cicflow_base_v3")          # aún no publicado: falla de forma explícita
    nuevo = schema.Contract(name="_prueba_v4b", model_schema="m", stored_features=("Protocol", "a", "b"),
                            derived_features=(), categorical=("Protocol",))
    try:
        schema.register_contract(nuevo)
        assert schema.get_contract("_prueba_v4b").model_features == ("Protocol", "a", "b")
        with pytest.raises(schema.SchemaError):
            schema.register_contract(nuevo)
    finally:
        schema.CONTRACTS.pop("_prueba_v4b", None)
    assert len(schema.get_contract().sha256()) == 64


def test_derivadas_iguales_que_el_backend():
    path = PKG.parents[1] / "backend" / "app" / "services" / "feature_contract.py"
    try:
        spec = importlib.util.spec_from_file_location("_fc", path)
        fc = importlib.util.module_from_spec(spec)
        import sys
        sys.modules["_fc"] = fc
        spec.loader.exec_module(fc)
    except Exception as e:                                # dependencias del backend ausentes
        pytest.skip(f"no se pudo importar feature_contract.py: {e}")
    df, _ = simulate_flows(200, 11, schema.EXTRACTOR_PYTHON, "Benign", "Benign", "2022-01-01 00:00:00")
    base = df[list(schema.BASE_COLUMNS_77)].astype(float)
    mine = schema.engineer_derived(base)
    theirs = base.copy()
    fc.engineer_features(theirs)
    for f in schema.DERIVED_FEATURES:
        assert np.allclose(mine[f], theirs[f], equal_nan=True), f
    stored = tuple(base.columns)
    M = schema.derived_from_matrix(base.to_numpy(dtype=np.float32), stored)
    assert np.allclose(M, mine[list(schema.DERIVED_FEATURES)].to_numpy(dtype=np.float32), rtol=1e-4, atol=1e-3)


# ══ Deduplicación con conteo, cuotas y pesos ═════════════════════════════════

def test_dedup_con_conteo_conserva_todas_las_filas(mini):
    u = "read_parquet('" + str(mini["cache"] / "uniq" / "*" / "*.parquet") + "')"
    a = q(f"SELECT sum(n_rows) n, count(*) k FROM {u}").iloc[0]
    b = q(f"SELECT count(*) n FROM {rows_sql(mini)} WHERE l1 >= 0").iloc[0]
    assert a.n == b.n and a.k < a.n                     # todas las filas válidas, menos vectores que filas
    assert q(f"SELECT count(*) c FROM (SELECT 1 FROM {u} GROUP BY group_id, l1, l2_family, l2_fine, feat_hash HAVING count(*) > 1)").c[0] == 0
    tr = sample(mini, "train")
    assert (tr.n_rows >= 1).all() and (tr.n_rows > 1).any()
    assert not tr.duplicated(["dataset", "l1", "l2_family", "l2_fine", "feat_hash"]).any()     # cada vector una vez


def test_pesos_por_conteo():
    n = np.array([1, 10, 1000])
    assert sampling.base_weight(n, "one").tolist() == [1, 1, 1]
    assert np.allclose(sampling.base_weight(n, "log1p"), np.log1p(n))
    assert sampling.base_weight(n, "cap", 100).tolist() == [1, 10, 100]
    assert sampling.base_weight(n, "count").tolist() == [1, 10, 1000]
    with pytest.raises(ValueError):
        sampling.base_weight(n, "raiz")


def test_equilibrio_benigno_malicioso_dentro_de_cada_fuente(mini):
    for part in ("train", "validation"):
        s = sample(mini, part)
        mass = s.groupby(["dataset", "l1"]).w_l1.sum().unstack()
        assert np.allclose(mass[0], mass[1], rtol=1e-3)                  # benigno = malicioso en cada fuente
        assert np.allclose(mass.sum(axis=1), mass.sum(axis=1).iloc[0], rtol=1e-3)   # cada fuente pesa lo mismo
        assert s.w_l1.mean() == pytest.approx(1.0, rel=1e-3)
        l2 = s[(s.l1 == 1) & ~s.l2_family.isin(taxonomy.SENTINELS)]
        fam = l2.groupby("l2_family").w_l2.sum()
        assert np.allclose(fam, fam.iloc[0], rtol=1e-3)
        assert (s.loc[s.l1 == 0, "w_l2"] == 0).all()
    w = sampling.balance_weights(np.ones(6), np.array(list("AAAAAB")), np.array([0, 0, 0, 0, 1, 1]))
    assert w[:4].sum() == pytest.approx(w[4]) and w[:5].sum() == pytest.approx(w[5])


def test_cuotas_reparto(mini):
    assert quotas.waterfill({"a": 5, "b": 100, "c": 100}, 65) == {"a": 5, "b": 30, "c": 30}
    assert sum(quotas.waterfill({"a": 3, "b": 3}, 100).values()) == 6
    cells = pd.DataFrame([
        {"dataset": "A", "group_id": f"A{i}", "l1": 0, "l2_family": "__BENIGN__", "l2_fine": "__BENIGN__", "capacity": 10}
        for i in range(5)] + [
        {"dataset": "A", "group_id": f"A{i}", "l1": 1, "l2_family": "DoS_DDoS", "l2_fine": "x", "capacity": 10000}
        for i in range(5)] + [
        {"dataset": "A", "group_id": "A9", "l1": 1, "l2_family": "Reconnaissance", "l2_fine": "y", "capacity": 40},
        {"dataset": "B", "group_id": "B0", "l1": 0, "l2_family": "__BENIGN__", "l2_fine": "__BENIGN__", "capacity": 10000},
        {"dataset": "B", "group_id": "B0", "l1": 1, "l2_family": "DoS_DDoS", "l2_fine": "x", "capacity": 10000}])
    out = quotas.allocate(cells, 2000, max_imbalance_ratio=4.0)
    by = out.groupby(["dataset", "l1"]).quota.sum()
    assert by["B", 0] == by["B", 1] == 500                       # equilibrio exacto donde hay capacidad
    assert by["A", 0] == 50 and by["A", 1] == 200                # benigno escaso: tope 4:1, sin pasar a B
    assert out[(out.dataset == "A") & (out.l2_family == "Reconnaissance")].quota.sum() == 40    # familia pequeña entera
    assert (out.quota <= out.capacity).all()
    free = quotas.allocate(cells, 2000, max_imbalance_ratio=None, redistribute_across_datasets=True)
    assert free.quota.sum() == 2000
    rep = mini["sampling"]["partitions"]["train"]["quotas"]
    assert rep["total_quota"] <= 1200


def test_no_observable_fuera_por_defecto(mini):
    assert taxonomy.NOT_OBSERVABLE not in set(sample(mini, "train").l2_family)
    assert taxonomy.NOT_OBSERVABLE in set(q(f"SELECT DISTINCT l2_family FROM {rows_sql(mini)}").l2_family)


# ══ Reproducibilidad ═════════════════════════════════════════════════════════

def _resample(mini, name, seed=None, sources_=None):
    cfg = json.loads(json.dumps(mini["cfg"]))
    if seed is not None:
        cfg["sampling"]["seed"] = seed
    if sources_ is not None:
        cfg["sources"] = sources_
    d = mini["cache"] / "runs" / name
    sampling.run(cfg, mini["cache"], mini["out"], d, threads=3, memory_limit="1GB", log=lambda *_: None)
    return pd.read_parquet(d / "sample" / "train.parquet"), pd.read_parquet(d / "sample" / "validation.parquet")


def test_misma_semilla_misma_muestra(mini):
    tr0, va0 = sample(mini, "train"), sample(mini, "validation")
    tr1, va1 = _resample(mini, "repro")                     # otro nº de hilos, mismo resultado
    pd.testing.assert_frame_equal(tr0, tr1)
    pd.testing.assert_frame_equal(va0, va1)
    tr2, _ = _resample(mini, "otra_semilla", seed=7)
    assert set(tr2.feat_hash) != set(tr0.feat_hash)


def test_particion_determinista(mini):
    g = splits.load_assignment(mini["out"])
    groups = (g.groupby(["group_id", "dataset", "capture_id", "class_key"], as_index=False)
              .agg(n_unique=("n_unique", "sum"), n_rows=("n_rows", "sum")))
    comp_map = dict(zip(g.group_id, g.component_id))
    a = splits.assign(splits.components_table(groups, comp_map))
    b = splits.assign(splits.components_table(groups.sample(frac=1, random_state=3), comp_map))
    assert dict(zip(a.component_id, a.partition)) == dict(zip(b.component_id, b.partition))
    assert splits.SPLIT_SEED != 20260807                     # no es la semilla del holdout consumido de v3


def test_ablacion_sin_unsw(mini):
    tr, va = _resample(mini, "sin_unsw", sources_=[sources.CICIOT, sources.IOT23])
    assert set(tr.dataset) == {sources.CICIOT, sources.IOT23} == set(va.dataset)


# ══ Guardas ══════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("bad", [
    "/ruta/datos_originales/Datasets_IoT/data/parquet_cache/x.parquet",
    "/ruta/datos_originales/salida.json",
    "/ruta/datos_originales/Datasets_IoT/__pycache__/x.pyc",
    "/tmp/datos_originales/x",
    "/ruta/otro_sitio/x.parquet",
    str(guard.PROJECT_ROOT / "backend" / "app" / "x.py"),
    str(guard.DATASETS_ROOT / "training_v3" / "x.py"),
    str(guard.DATASETS_ROOT / "extractor_v4" / "x.py"),
])
def test_guarda_de_escritura_rechaza(bad):
    with pytest.raises(guard.WriteGuardError):
        guard.assert_writable(bad)
    with pytest.raises(guard.WriteGuardError):
        guard.safe_write_text(bad, "x")
    with pytest.raises(guard.WriteGuardError):
        guard.safe_mkdir(bad)


def test_guarda_de_escritura_acepta_lo_permitido():
    for ok in (guard.CACHE_ROOT / "rows" / "a.parquet", guard.OUTPUT_ROOT / "runs" / "r" / "m.json",
               guard.TRAINING_ROOT / "tests" / "x", guard.DOCS_ROOT / "pipeline_v4.md", guard.DOCS_ROOT / "censo_datos.md"):
        assert guard.assert_writable(ok)
    with pytest.raises(guard.WriteGuardError):
        guard.assert_writable(guard.DOCS_ROOT / "02_PLAN_MEJORA.md")


def test_guarda_resuelve_enlaces_simbolicos(tmp_path, monkeypatch):
    monkeypatch.setenv("IOT_V4_EXTRA_WRITE_ROOT", str(tmp_path))
    target = tmp_path / "datos_originales"
    target.mkdir()
    link = tmp_path / "inocente"
    link.symlink_to(target)
    with pytest.raises(guard.WriteGuardError):
        guard.assert_writable(link / "x.parquet")
    assert guard.assert_writable(tmp_path / "bien" / "x.parquet")


def test_la_cache_se_niega_a_escribir_en_el_arbol_protegido():
    with pytest.raises(guard.WriteGuardError):
        cache.build_all(Path("/ruta/datos_originales/Datasets_IoT/data/parquet_cache_v4"))
    with pytest.raises(guard.WriteGuardError):
        cache.connect(Path("/ruta/datos_originales/tmp"))


def test_datos_externos_vetados_para_entrenar():
    for name in ("Edge-IIoTset", "CIC-ToN-IoT"):
        with pytest.raises(sources.SourceError):
            sources.enabled_sources([sources.CICIOT, name])
    for p in ("/x/data/Validacion_externa/CIC-ToN-IoT/a.csv", "/x/data/Validacion_externa/Edge-IIoTset-csv/a.csv",
              "/x/data/Capturas_IoT_Real/csv/a.csv"):
        with pytest.raises(guard.ExternalDataError):
            guard.assert_training_readable(p)
    assert not set(sources.SOURCES) & set(sources.EXTERNAL_ONLY)


def test_raiz_de_datos_por_variable_de_entorno(monkeypatch, tmp_path):
    monkeypatch.delenv("IOT_DATA_ROOT", raising=False)
    assert str(guard.data_root()) == guard.DEFAULT_DATA_ROOT
    monkeypatch.setenv("IOT_DATA_ROOT", str(tmp_path))
    assert guard.training_data_root() == tmp_path / "Entrenamiento"


def test_sin_smote_ni_optuna_ni_v2():
    banned = {"imblearn", "optuna", "unified_iot_pipeline", "training_v3"}
    for p in MODULES:
        for n in ast.walk(ast.parse(p.read_text())):
            mods = []
            if isinstance(n, ast.Import):
                mods = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                mods = [n.module or ""]
            assert not [m for m in mods if m.split(".")[0] in banned], f"{p.name}: {mods}"
            if isinstance(n, ast.Name):
                assert n.id not in ("SMOTE", "ADASYN"), p.name


# ══ Modelos, métricas y artefactos (extremo a extremo en miniatura) ══════════

def test_sequence_igual_que_matriz(mini):
    c = schema.get_contract()
    path = mini["run_dir"] / "sample" / "train.parquet"
    X = lgbdata.load_matrix(path, c)
    seq = lgbdata.ParquetSequence(path, c, batch_size=100)
    assert len(seq) == len(X) and X.dtype == np.float32 and X.shape[1] == 76
    assert np.array_equal(seq[5:205], X[5:205], equal_nan=True)
    assert np.array_equal(seq[17], X[17].astype(np.float64), equal_nan=True)
    assert np.array_equal(seq[[3, 400, 9]], X[[3, 400, 9]], equal_nan=True)
    rows = np.array([2, 50, 51, 700])
    sub = lgbdata.ParquetSequence(path, c, rows=rows)
    assert len(sub) == 4 and np.array_equal(sub[0:4], X[rows], equal_nan=True)
    assert len(lgbdata.ParquetSequence(path, c, limit=10)) == 10
    with pytest.raises(MemoryError):
        lgbdata.load_matrix(path, c, max_gib=1e-6)
    df = pd.read_parquet(path)
    eng = schema.engineer_derived(df.rename(columns={}))[list(schema.DERIVED_FEATURES)].to_numpy(dtype=np.float32)
    assert np.allclose(X[:, -8:], eng, rtol=1e-4, atol=1e-3, equal_nan=True)


def test_extremo_a_extremo_artefactos(mini, trained):
    odir = trained["odir"]
    for f in ("contract.json", "feature_list.json", "thresholds.json", "classes.json",
              "taxonomy.json", "metrics_validation.json", "MANIFEST.json", "models/l1_lgb.txt",
              "models/l2_family_lgb.txt", "models/l2_fine_lgb.txt", "models/l1_rf.joblib", "models/l2_family_rf.joblib",
              "models/preprocessor.joblib", "models/calibrators.joblib", "provenance_probe.json"):
        assert (odir / f).exists(), f
    fl = json.loads((odir / "feature_list.json").read_text())
    assert fl["final_features"] == list(schema.get_contract().model_features) and fl["n_features"] == 76
    doc = trained["doc"]
    assert doc["partition"] == "validation" and doc["test_sellado"] == "no leído"
    l1 = doc["l1"]["lgb_calibrado_oof"]
    assert set(l1["by_dataset"]) == {sources.CICIOT, sources.IOT23, sources.UNSW}
    for d in l1["by_dataset"].values():
        assert {"f1_macro", "mcc", "pr_auc", "fpr", "fnr"} <= set(d)
    assert {"f1_macro", "mcc", "pr_auc", "fpr", "fnr", "worst_dataset"} <= set(l1["domain_macro"])
    assert "per_class" in doc["l2_family"]["lgb_argmax"]["pooled"]
    assert "f1_macro" in doc["l2_fine"]["lgb_argmax"]["domain_macro"]
    assert set(json.loads((odir / "classes.json").read_text())["l2_family"]) <= set(taxonomy.L2_FAMILIES)
    pr = trained["probe"]["scenarios"]
    assert "sin_CIC-UNSW-NB15" in pr and "balanced_accuracy" in pr["todas_las_fuentes"]["solo_benigno"]


def test_manifiesto_detecta_cambios(mini, trained, tmp_path, monkeypatch):
    import shutil
    d = tmp_path / "run"
    shutil.copytree(trained["odir"], d)
    assert manifest.verify(d) == []
    (d / "thresholds.json").write_text("{}")
    assert manifest.verify(d) == ["thresholds.json"]


def test_metricas_l1_valores_conocidos():
    df = pd.DataFrame({"dataset": ["A"] * 8 + ["B"] * 4, "group_id": list("aabbccdd") + list("eeff"),
                       "y": [1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0],
                       "pred": [1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0],
                       "score": [.9, .8, .7, .4, .1, .2, .3, .6, .9, .8, .1, .2]})
    r = metrics.l1_report(df, n_boot=50, seed=1)
    a = r["by_dataset"]["A"]
    assert a["fpr"] == 0.25 and a["fnr"] == 0.25 and a["f1_macro"] == pytest.approx(0.75)
    assert a["mcc"] == pytest.approx(0.5)
    assert r["by_dataset"]["B"]["f1_macro"] == 1.0
    assert r["domain_macro"]["f1_macro"] == pytest.approx((0.75 + 1.0) / 2)       # media entre fuentes, no pooled
    assert r["domain_macro"]["worst_dataset"] == "A"
    lo, hi = a["ci95"]["f1_macro"]
    assert 0 <= lo <= hi <= 1
    w = metrics.l1_report(df.assign(n=[100] + [1] * 11), weight="n", n_boot=0)
    assert w["by_dataset"]["A"]["fnr"] < 0.25


def test_metricas_l2_valores_conocidos():
    df = pd.DataFrame({"dataset": ["A"] * 6, "group_id": list("aabbcc"), "y": [0, 0, 1, 1, 2, 2],
                       "pred": [0, 0, 1, 0, 2, 2]})
    r = metrics.l2_report(df, ["x", "y", "z"], subset=["x", "z"], n_boot=30)
    p = r["pooled"]["per_class"]
    assert p["x"]["f1"] == pytest.approx(0.8) and p["y"]["f1"] == pytest.approx(2 / 3) and p["z"]["f1"] == 1.0
    assert r["pooled"]["f1_macro"] == pytest.approx((0.8 + 2 / 3 + 1) / 3)
    assert r["pooled"]["f1_macro_subset"] == pytest.approx(0.9)


def test_umbrales_y_calibracion_usan_ajuste_cruzado():
    from training_v4 import train
    rng = np.random.default_rng(0)
    n = 4000
    meta = pd.DataFrame({"dataset": rng.choice(["A", "B"], n), "group_id": rng.integers(0, 40, n).astype(str)})
    meta["group_id"] = meta.dataset + meta.group_id
    folds = train.group_folds(meta, 1)
    assert meta.assign(f=folds).groupby("group_id").f.nunique().max() == 1      # el grupo no se parte
    assert set(folds) == {0, 1}
    y = rng.integers(0, 2, n)
    p = np.clip(0.3 * y + rng.normal(0.3, 0.15, n), 0, 1)
    cf = train.crossfit_l1(p, y, np.ones(n), meta.dataset.to_numpy(), folds)
    assert 0.02 <= cf["threshold"] <= 0.98 and len(cf["oof_p"]) == n
    assert metrics.ece(y, cf["oof_p"]) < metrics.ece(y, p)
    assert (cf["oof_pred"] == y).mean() > 0.75

"""Enmienda de etiquetas de IoT-23, caché desactualizada y partición fijada."""
import json
import os
import time

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from training_v4 import cache_v3, relabel_amend, splits

IP = "10.0.0.5"
LABEL_SCHEMA = pa.schema([("obs_hash", pa.uint64()), ("label_orig", pa.string()), ("detailed_orig", pa.string()),
                          ("label_connlog", pa.string()), ("detailed_connlog", pa.string()),
                          ("match_status", pa.string()), ("match_dir", pa.string()), ("overlap_s", pa.float64()),
                          ("zeek_uid", pa.string()), ("conn_state", pa.string()), ("history", pa.string()),
                          ("service", pa.string()), ("clock_offset_s", pa.float64()),
                          ("label_corrected", pa.string()), ("detailed_corrected", pa.string()),
                          ("correction_rule", pa.string()), ("correction_reason", pa.string()),
                          ("n_candidates", pa.int64()), ("n_rows", pa.int64())])


def _lab(uid, state, label="Benign", det="Benign", rule="connlog", direction="fwd", h=0):
    return {"obs_hash": h, "label_orig": "-", "detailed_orig": "-", "label_connlog": "Benign" if rule == "connlog" else label,
            "detailed_connlog": "-", "match_status": "matched", "match_dir": direction, "overlap_s": 1.0,
            "zeek_uid": uid, "conn_state": state, "history": "ShR", "service": None, "clock_offset_s": 0.0,
            "label_corrected": label, "detailed_corrected": det, "correction_rule": rule, "correction_reason": "x",
            "n_candidates": 1, "n_rows": 1}


def _conn(uid, orig, oport, resp, rport, proto, state, ts):
    return {"ts": ts, "uid": uid, "orig_h": orig, "orig_p": oport, "resp_h": resp, "resp_p": rport, "proto": proto,
            "conn_state": state}


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("IOT_V4_EXTRA_WRITE_ROOT", str(tmp_path))
    for name, sub in (("LABELS_DIR", "labels"), ("CONNLOG_DIR", "connlog"), ("OUT_DIR", "out")):
        (tmp_path / sub).mkdir()
        monkeypatch.setattr(relabel_amend, name, tmp_path / sub)
    monkeypatch.setattr(relabel_amend, "MANUAL", [
        {"id": "M1", "capture": "CAP", "ext_ip": "1.2.3.4", "ext_port": 4975, "proto": 6, "detailed": "C&C",
         "evidence": "IRC"},
        {"id": "M3", "capture": "CAP", "ext_ip": None, "ext_port_min": 1024, "ext_port_excl": (1900,), "proto": 17,
         "detailed": "C&C", "refine_r2": True, "evidence": "DHT"}])
    t0 = 1_600_000_200.0
    conns = [_conn("u1", IP, 40000, "1.2.3.4", 4975, 6, "S3", t0),                  # C&C saliente
             _conn("u2", "1.2.3.4", 4975, IP, 40001, 6, "OTH", t0),                 # C&C, sentido inverso
             _conn("u3", IP, 40002, "9.9.9.1", 8081, 6, "RSTO", t0 + 1),            # escaneo con respuesta
             _conn("u4", IP, 53, "10.0.0.1", 53, 17, "SF", t0),                     # DNS: no cambia
             _conn("u5", IP, 29930, "8.8.4.4", 6881, 17, "SF", t0),                 # DHT benigno
             _conn("u6", IP, 29930, "8.8.4.5", 51413, 17, "SF", t0),                # DHT que R2 dejó sin familia
             _conn("u7", IP, 29930, "192.168.1.9", 51413, 17, "SF", t0),            # par privado: no cambia
             _conn("u8", IP, 40003, "9.9.9.2", 2323, 6, "RSTO", t0 + 900)]          # RSTO sin abanico: no cambia
    conns += [_conn(f"s{i}", IP, 41000 + i, f"7.7.{i // 250}.{i % 250}", 8081, 6, "S0", t0 + 2) for i in range(120)]
    conns += [_conn(f"t{i}", IP, 42000 + i, f"6.6.6.{i}", 2323, 6, "S0", t0 + 900) for i in range(50)]
    pq.write_table(pa.Table.from_pylist(conns), tmp_path / "connlog" / "CAP.parquet")
    labs = [_lab("u1", "S3", h=1), _lab("u2", "OTH", direction="rev", h=2), _lab("u3", "RSTO", h=3),
            _lab("u4", "SF", h=4), _lab("u5", "SF", h=5), _lab("u6", "SF", "Malicious", "-", "R2", h=6),
            _lab("u7", "SF", h=7), _lab("u8", "RSTO", h=8)]
    pq.write_table(pa.Table.from_pylist(labs, schema=LABEL_SCHEMA), tmp_path / "labels" / "pcap.parquet")
    meta = {"params": {"capture": "CAP", "infected_ip": IP, "r1": {"rules": ["R1", "R2"],
            "states": ["REJ", "RSTOS0", "S0", "SH"], "protos": [6], "r2_protos": [6, 17], "min_dst_ips": 100,
            "window_s": 300.0}}, "labels_corrected": []}
    (tmp_path / "labels" / "pcap.meta.json").write_text(json.dumps(meta))
    return tmp_path


def test_enmienda_aplica_reglas_conserva_esquema_y_es_idempotente(setup):
    import duckdb
    con = duckdb.connect()
    mp = setup / "labels" / "pcap.meta.json"
    r = relabel_amend.amend_one(con, mp)
    assert r["by_rule"] == {"M1": 2, "M3": 2, "R1b": 1}
    t = pq.read_table(setup / "labels" / "pcap.parquet")
    assert t.schema.equals(LABEL_SCHEMA, check_metadata=False)
    d = {row["obs_hash"]: row for row in t.to_pylist()}
    assert (d[1]["label_corrected"], d[1]["detailed_corrected"], d[1]["correction_rule"]) == ("Malicious", "C&C", "M1")
    assert d[2]["correction_rule"] == "M1"                                    # sentido inverso de la misma sesión
    assert (d[3]["detailed_corrected"], d[3]["correction_rule"]) == ("PartOfAHorizontalPortScan", "R1b")
    assert (d[5]["detailed_corrected"], d[6]["detailed_corrected"]) == ("C&C", "C&C")  # M3 también precisa R2
    for h in (4, 7, 8):                                                       # DNS, par privado, RSTO sin abanico
        assert d[h]["label_corrected"] == "Benign"
    assert "iot23_enmienda@1.0.0" in d[1]["correction_reason"]
    ch = pq.read_table(setup / "out" / "pcap.cambios.parquet").to_pandas()
    assert len(ch) == 5 and set(ch.regla_despues) == {"M1", "M3", "R1b"}
    m = json.loads(mp.read_text())
    assert m["enmiendas"][0]["n_cambios_filas"] == 5 and m["labels_corrected_antes_enmienda"] == []
    assert relabel_amend.amend_one(con, mp)["n_changed_rows"] == 0           # segunda pasada: nada


def test_simulacion_no_escribe(setup):
    import duckdb
    before = (setup / "labels" / "pcap.parquet").read_bytes()
    r = relabel_amend.amend_one(duckdb.connect(), setup / "labels" / "pcap.meta.json", dry_run=True)
    assert r["n_changed_rows"] == 5
    assert (setup / "labels" / "pcap.parquet").read_bytes() == before
    assert not (setup / "out" / "pcap.cambios.parquet").exists()


def test_cache_desactualizada_si_la_entrada_es_posterior(tmp_path):
    done, src = tmp_path / "stats.json", tmp_path / "labels.parquet"
    src.write_text("a")
    done.write_text("b")
    old = time.time() - 100
    os.utime(src, (old, old))
    assert not cache_v3.is_stale(done, src)
    os.utime(src, None)
    os.utime(done, (old, old))
    assert cache_v3.is_stale(done, src)


def test_particion_fijada_copia_grupos_y_rechaza_cambios(tmp_path, monkeypatch):
    monkeypatch.setenv("IOT_V4_EXTRA_WRITE_ROOT", str(tmp_path))
    prev = pd.DataFrame({"group_id": ["a", "a", "b", "c"], "partition": ["train", "train", "validation", "test"]})
    d = tmp_path / "splits" / "old"
    d.mkdir(parents=True)
    prev.to_parquet(d / "groups.parquet")
    g = pd.DataFrame({"group_id": ["c", "a", "b"], "class_key": ["x", "y", "x"]})
    assert list(splits.pinned_partition(g, tmp_path, "old")) == ["test", "train", "validation"]
    with pytest.raises(splits.SplitError):
        splits.pinned_partition(pd.DataFrame({"group_id": ["a", "b"]}), tmp_path, "old")
    (d / "TEST_CONSUMED.json").write_text("{}")
    with pytest.raises(splits.SealedTestError):
        splits.pinned_partition(g, tmp_path, "old")

"""Entradas intactas (X1), lectores, salidas (CSV, Parquet, JSON lateral) y paralelismo."""
import json
import os
import stat

import pyarrow.parquet as pq
import pytest

from extractor_v4.contract import LEGACY_COLUMNS, V3_DTYPES, V3_NAMES
from extractor_v4.extractor import extract_file
from extractor_v4.sources import CaptureFormatError, open_capture, write_pcap_slice

from .helpers import (C, S, arp_frame, as_eth, eth, read_csv, scenario_handshake, sha256, udp, v3,
                      write_pcap)


def _mixed():
    pk = as_eth(scenario_handshake())
    pk += [(1.0 + i * 0.1, eth(udp(C, f"10.0.1.{i % 7 + 1}", 2000 + i, 53, b"q" * (20 + i)))) for i in range(40)]
    pk += [(6.0, arp_frame())]
    return sorted(pk, key=lambda x: x[0])


@pytest.mark.parametrize("mode", ["cicflow_base_v3", "legacy_v2"])
def test_input_is_never_deleted_or_modified(tmp_path, mode):
    src_dir = tmp_path / "entrada"
    src_dir.mkdir()
    p = write_pcap(src_dir / "cap.pcap", _mixed())
    os.chmod(p, stat.S_IRUSR)                        # solo lectura: abrirlo para escribir fallaria
    before = (sha256(p), os.stat(p).st_size, os.stat(p).st_mtime_ns, sorted(os.listdir(src_dir)))
    meta = extract_file(p, str(tmp_path / "salida"), mode=mode)
    after = (sha256(p), os.stat(p).st_size, os.stat(p).st_mtime_ns, sorted(os.listdir(src_dir)))
    assert os.path.exists(p)
    assert before == after
    assert meta["input"]["sha256"] == before[0] and meta["input"]["size_bytes"] == before[1]
    assert meta["flows"]["emitted"] > 0


def test_output_cannot_overwrite_input(tmp_path):
    p = write_pcap(tmp_path / "cap.csv", _mixed())      # nombre malicioso: la salida seria cap.csv
    h = sha256(p)
    with pytest.raises(ValueError):
        extract_file(p, str(tmp_path), out_stem="cap")
    assert sha256(p) == h


def test_zero_flows_keeps_input_and_reports(tmp_path):
    p = write_pcap(tmp_path / "solo_arp.pcap", [(0.0, arp_frame())])
    h = sha256(p)
    for mode in ("cicflow_base_v3", "legacy_v2"):
        m = extract_file(p, str(tmp_path / mode), mode=mode, formats=("csv",))
        assert m["flows"]["emitted"] == 0 and m["packets"]["dropped_total"] == 1
    assert sha256(p) == h


def test_sidecar_csv_and_parquet(tmp_path):
    p = write_pcap(tmp_path / "cap.pcap", _mixed())
    meta = extract_file(p, str(tmp_path / "o"))
    side = json.load(open(meta["sidecar"]))
    assert side["extractor_version"] == "4.1.0" and side["contract"] == "cicflow_base_v3"
    assert side["input"]["sha256"] == sha256(p)
    assert side["packets"]["read"] == 52 and side["packets"]["used"] == 51
    assert side["packets"]["dropped"] == {"arp": 1}
    assert side["flows"]["emitted"] == 41 and sum(side["flows"]["close_reasons"].values()) == 41
    assert side["params"]["idle_timeout_s"] == 120.0 and side["params"]["ddof"] == 1
    assert side["capture"]["read_whole_file"] is True
    rows = read_csv(side["outputs"]["csv"])
    pf = pq.ParquetFile(side["outputs"]["parquet"])
    assert pf.metadata.row_group(0).column(0).compression == "ZSTD"
    t = pf.read()
    assert t.column_names == V3_NAMES and t.num_rows == len(rows) == 41
    for name in V3_NAMES:
        kind = {"int": "int64", "float": "double", "str": "string"}[V3_DTYPES[name]]
        assert str(t.schema.field(name).type) == kind, name
    d = t.to_pylist()
    for a, b in zip(rows, d):
        assert a["Flow ID"] == b["Flow ID"] and float(a["Flow Duration"]) == b["Flow Duration"]
        assert b["extractor_version"] == "4.1.0" and b["contract_version"] == "cicflow_base_v3@3.1.0"
    # modo legado: 84 columnas exactas y Parquet con las mismas
    m = extract_file(p, str(tmp_path / "l"), mode="legacy_v2")
    assert list(read_csv(m["outputs"]["csv"])[0].keys()) == LEGACY_COLUMNS
    assert pq.read_table(m["outputs"]["parquet"]).column_names == LEGACY_COLUMNS


def test_pcap_and_pcapng_give_identical_rows(tmp_path):
    a = write_pcap(tmp_path / "a.pcap", _mixed())
    b = write_pcap(tmp_path / "a.pcapng", _mixed(), ng=True)
    ra, ma = v3(a, tmp_path / "oa", capture_id="x")
    rb, mb = v3(b, tmp_path / "ob", capture_id="x")
    assert ma["capture"]["format"] == "pcap" and mb["capture"]["format"] == "pcapng"
    assert ra == rb


def test_truncated_capture_is_read_up_to_the_cut(tmp_path):
    for ng in (False, True):
        full = write_pcap(tmp_path / f"full{ng}.cap", _mixed(), ng=ng)
        data = open(full, "rb").read()
        cut = tmp_path / f"cut{ng}.cap"
        cut.write_bytes(data[:-25])                      # ultimo paquete incompleto
        _, m = v3(str(cut), tmp_path / f"o{ng}")
        assert m["packets"]["read"] == 51
        assert m["capture"]["truncated_tail_bytes"] > 0
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"esto no es un pcap")
    with pytest.raises(CaptureFormatError):
        v3(str(bad), tmp_path / "ob")


def test_max_packets_and_slice(tmp_path):
    p = write_pcap(tmp_path / "cap.pcapng", _mixed(), ng=True)
    r1, m1 = v3(p, tmp_path / "o1", max_packets=20, capture_id="x")
    assert m1["packets"]["read"] == 20 and m1["capture"]["read_whole_file"] is False
    assert all(x["Close Reason"] in ("cut", "fin") for x in r1)
    sl = str(tmp_path / "slice.pcap")
    assert write_pcap_slice(p, sl, 20) == 20
    r2, m2 = v3(sl, tmp_path / "o2", capture_id="x")
    strip = lambda rows: [{k: v for k, v in r.items() if k != "Close Reason"} for r in rows]
    assert strip(r1) == strip(r2)


def test_parallel_workers_give_the_same_flows(tmp_path):
    p = write_pcap(tmp_path / "cap.pcap", _mixed())
    r1, m1 = v3(p, tmp_path / "o1", formats=("csv", "parquet"))
    r2, m2 = v3(p, tmp_path / "o2", formats=("csv", "parquet"), workers=3)
    key = lambda r: (r["Flow Start Us"], r["Flow ID"])
    assert sorted(r1, key=key) == sorted(r2, key=key)
    assert m2["packets"]["read"] == 52 and m2["packets"]["used"] == 51 and m2["packets"]["dropped"] == {"arp": 1}
    assert m2["performance"]["workers"] == 3 and sum(m2["packets"]["used_per_shard"]) == 51
    t = pq.read_table(m2["outputs"]["parquet"])
    assert t.num_rows == 41
    assert not [x for x in os.listdir(tmp_path / "o2") if x.startswith(".")]   # sin restos temporales
    assert json.load(open(m2["sidecar"]))["flows"]["emitted"] == 41

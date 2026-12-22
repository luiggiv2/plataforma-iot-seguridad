"""Regresion del modo legacy_v2.

1. Contra los CSV de tesis (generados por ``pcap_to_cicflowmeter2.py``) de
   capturas GothAM y de una captura de hogar: identidad byte a byte.
2. Contra el propio script de referencia ejecutado sobre un tramo de una
   captura de hogar y sobre PCAP sinteticos: identidad byte a byte.
3. Coherencia cruzada v3 <-> legado sobre trafico real: con los cierres TCP y
   el tiempo activo desactivados, v3 produce los mismos flujos y sus columnas
   de trama/cabecera reconstruyen las del legado.

Las pruebas con datos reales se saltan si la carpeta de solo lectura no esta.
"""
import contextlib
import importlib.util
import io
import os
import sys

import pytest

from extractor_v4.extractor import extract_file
from extractor_v4.flow_v3 import FlowConfig
from extractor_v4.sources import write_pcap_slice

from .conftest import DATASETS
from .helpers import GOTHAM, HOGAR, as_eth, eth, read_csv, scenario_handshake, sha256, udp, write_pcap, C, S

REFERENCE_SCRIPT = os.path.join(DATASETS, "pcap_to_cicflowmeter2.py")

THESIS_CASES = [
    (os.path.join(GOTHAM, "Metasploit_prueba.pcap"), os.path.join(GOTHAM, "Metasploit_prueba.csv")),
    (os.path.join(GOTHAM, "benigno1h.pcap"), os.path.join(GOTHAM, "benigno1h.csv")),
    (os.path.join(GOTHAM, "benigno3h.pcap"), os.path.join(GOTHAM, "benigno3h.csv")),
    (os.path.join(GOTHAM, "DOS_Prueba.pcap"), os.path.join(GOTHAM, "DOS_prueba.csv")),
    (os.path.join(HOGAR, "capturareal1filtrada.pcapng"), os.path.join(HOGAR, "csv", "capturareal1filtrada.csv")),
]


def _reference_module():
    """Importa el script de referencia sin ejecutarlo y sin escribir .pyc."""
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("ref_pcap_to_cicflowmeter2", REFERENCE_SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def _run_reference(pcap, out_csv):
    """Ejecuta SOLO ``procesar_pcap`` (la funcion que no borra nada; el borrado
    del original esta en ``procesar_wrapper``, que aqui no se llama)."""
    ref = _reference_module()
    with contextlib.redirect_stdout(io.StringIO()):
        ref.procesar_pcap(pcap, out_csv)


@pytest.mark.parametrize("pcap,csv_ref", THESIS_CASES, ids=[os.path.basename(c[0]) for c in THESIS_CASES])
def test_legacy_mode_is_byte_identical_to_thesis_csv(tmp_path, pcap, csv_ref):
    if not (os.path.exists(pcap) and os.path.exists(csv_ref)):
        pytest.skip("datos de solo lectura no disponibles")
    h = sha256(pcap)
    m = extract_file(pcap, str(tmp_path), mode="legacy_v2", formats=("csv",), hash_input=False)
    with open(m["outputs"]["csv"], "rb") as a, open(csv_ref, "rb") as b:
        mine, ref = a.read(), b.read()
    assert mine.count(b"\n") == ref.count(b"\n")
    assert mine == ref
    assert sha256(pcap) == h


def test_legacy_mode_matches_reference_script_on_home_capture_slice(tmp_path):
    src = os.path.join(HOGAR, "capturareal2.pcapng")
    if not os.path.exists(src):
        pytest.skip("captura de hogar no disponible")
    sl = str(tmp_path / "tramo.pcap")
    assert write_pcap_slice(src, sl, 150_000) == 150_000       # cruza dos volcados de 70 000 paquetes
    ref_csv = str(tmp_path / "ref.csv")
    _run_reference(sl, ref_csv)
    m = extract_file(sl, str(tmp_path / "mine"), mode="legacy_v2", formats=("csv",))
    with open(m["outputs"]["csv"], "rb") as a, open(ref_csv, "rb") as b:
        mine, ref = a.read(), b.read()
    assert mine.count(b"\n") > 100
    assert mine == ref
    assert os.path.exists(sl)          # ni el script de referencia (procesar_pcap) ni el modo legado lo borran


@pytest.mark.skipif(not os.path.exists(REFERENCE_SCRIPT), reason="script de referencia no incluido en el repositorio")
def test_legacy_mode_matches_reference_script_on_synthetic(tmp_path):
    pk = as_eth(scenario_handshake()) + as_eth(scenario_handshake(base=6.0, isn=9))
    pk += [(200.0 + i * 130, eth(udp(C, S, 1000, 2000, b"a" * (10 + i)))) for i in range(4)]   # expira por inactividad
    p = write_pcap(tmp_path / "s.pcap", sorted(pk, key=lambda x: x[0]))
    ref_csv = str(tmp_path / "ref.csv")
    _run_reference(p, ref_csv)
    m = extract_file(p, str(tmp_path / "mine"), mode="legacy_v2", formats=("csv",))
    assert open(m["outputs"]["csv"], "rb").read() == open(ref_csv, "rb").read()
    assert len(read_csv(ref_csv)) == 5


@pytest.mark.parametrize("name", ["Metasploit_prueba.pcap", "benigno1h.pcap"])
def test_v3_with_legacy_boundaries_reconstructs_legacy_columns(tmp_path, name):
    pcap = os.path.join(GOTHAM, name)
    if not os.path.exists(pcap):
        pytest.skip("datos de solo lectura no disponibles")
    cfg = FlowConfig(tcp_close=False, split_on_new_syn=False, active_timeout_s=0, ddof=0)
    mv = extract_file(pcap, str(tmp_path / "v3"), cfg=cfg, formats=("csv",), hash_input=False)
    ml = extract_file(pcap, str(tmp_path / "l"), mode="legacy_v2", formats=("csv",), hash_input=False)
    v = read_csv(mv["outputs"]["csv"])
    l = read_csv(ml["outputs"]["csv"])
    assert len(v) == len(l)
    kv = sorted(v, key=lambda r: (r["Flow ID"], int(r["Flow Start Us"])))
    kl = sorted(l, key=lambda r: (r["Flow ID"], r["Timestamp"], float(r["Flow Duration"])))
    from collections import Counter
    assert Counter(r["Flow ID"] for r in v) == Counter(r["Flow ID"] for r in l)
    # emparejar por Flow ID cuando es unico (la gran mayoria)
    cnt = Counter(r["Flow ID"] for r in v)
    lv = {r["Flow ID"]: r for r in v if cnt[r["Flow ID"]] == 1}
    ll = {r["Flow ID"]: r for r in l if cnt[r["Flow ID"]] == 1}
    assert len(lv) > 0.9 * len(v)
    same = ["Tot Fwd Pkts", "Tot Bwd Pkts", "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
            "ACK Flag Cnt", "Fwd PSH Flags", "Bwd PSH Flags", "Init Fwd Win Byts", "Init Bwd Win Byts",
            "Fwd Act Data Pkts", "Protocol"]
    for fid, a in lv.items():
        b = ll[fid]
        for c in same:
            if c == "Fwd Act Data Pkts" and a["Protocol"] not in ("6", "17"):
                continue      # el legado solo cuenta payload en TCP/UDP; v3 tambien en ICMP y otros
            assert float(a[c]) == float(b[c]), (fid, c)
        assert int(a["Fwd Frame Byts"]) == int(b["TotLen Fwd Pkts"]), fid
        assert int(a["Bwd Frame Byts"]) == int(b["TotLen Bwd Pkts"]), fid
        if a["Protocol"] in ("6", "17"):
            assert int(a["Fwd Header Len"]) + int(a["Fwd L3 Hdr Len"]) == int(b["Fwd Header Len"]), fid
            assert int(a["Bwd Header Len"]) + int(a["Bwd L3 Hdr Len"]) == int(b["Bwd Header Len"]), fid
        else:   # el legado no cuenta cabecera de transporte fuera de TCP/UDP
            assert int(a["Fwd L3 Hdr Len"]) == int(b["Fwd Header Len"]), fid
        assert float(a["Flow Duration"]) == pytest.approx(float(b["Flow Duration"]), abs=2.0), fid   # us enteros vs float
        assert float(a["Flow IAT Mean"]) == pytest.approx(float(b["Flow IAT Mean"]), abs=2.0), fid
        assert float(a["Flow IAT Std"]) == pytest.approx(float(b["Flow IAT Std"]), rel=1e-6, abs=2.0), fid
        assert float(a["Idle Mean"]) == pytest.approx(float(b["Idle Mean"]), rel=1e-9, abs=2.0), fid
        assert float(a["Active Mean"]) == pytest.approx(float(b["Active Mean"]), rel=1e-9, abs=2.0), fid

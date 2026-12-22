"""Modo en vivo (X9): pcap servido por una tuberia."""
import os
import subprocess
import sys
import threading
import time

from extractor_v4.flow_v3 import FlowConfig
from extractor_v4.live import run_live

from .conftest import DATASETS
from .helpers import C, S, T0, as_eth, eth, read_csv, scenario_handshake, udp, v3, write_pcap


def _cap(tmp_path, ng=False):
    pk = as_eth(scenario_handshake())
    pk += [(1.0 + i * 0.5, eth(udp(C, f"10.0.2.{i % 5 + 1}", 3000 + i, 53, b"q" * (20 + i)))) for i in range(60)]
    pk += as_eth(scenario_handshake(base=200.0, sport=40010))
    pk += [(400.0, eth(udp(C, S, 9, 9, b"fin")))]
    return write_pcap(tmp_path / ("cap.pcapng" if ng else "cap.pcap"), sorted(pk, key=lambda x: x[0]), ng=ng)


def _key(r):
    return (r["Flow Start Us"], r["Flow ID"])


def test_cli_live_from_pipe_equals_file_extraction(tmp_path):
    """`cat captura | extractor live --stdin` produce las mismas filas que leer el archivo."""
    for ng in (False, True):
        p = _cap(tmp_path, ng)
        ref, _ = v3(p, tmp_path / f"file{ng}", capture_id="sensor")
        out = tmp_path / f"live{ng}"
        with open(p, "rb") as src:
            cat = subprocess.Popen(["cat"], stdin=src, stdout=subprocess.PIPE)
            proc = subprocess.run(
                [sys.executable, "-m", "extractor_v4", "live", "--stdin", "-o", str(out), "--name", "sensor",
                 "--capture-id", "sensor", "--emit-interval", "0.2", "--clock", "packet", "--jsonl"],
                stdin=cat.stdout, capture_output=True, cwd=DATASETS, timeout=120)
            cat.wait()
        assert proc.returncode == 0, proc.stderr.decode()
        rows = read_csv(out / "sensor.csv")
        assert len(rows) == len(ref) == 63
        assert sorted(rows, key=_key) == sorted(ref, key=_key)
        assert proc.stdout.count(b"\n") == 63                       # una linea JSON por flujo
        assert (out / "sensor.meta.json").exists()


def test_live_emits_incrementally_while_the_pipe_is_open(tmp_path):
    """Los flujos cerrados salen al CSV sin esperar al final del flujo de entrada,
    y los inactivos expiran por reloj de pared aunque no lleguen mas paquetes."""
    p = write_pcap(tmp_path / "a.pcap", as_eth(scenario_handshake()) + [(0.5, eth(udp(C, S, 7, 7, b"x" * 9)))])
    data = open(p, "rb").read()
    r, w = os.pipe()
    out = tmp_path / "live"
    result = {}

    def consume():
        with os.fdopen(r, "rb") as src:
            result["meta"] = run_live(src, str(out), "s", FlowConfig(idle_timeout_s=1.0, scan_interval_s=0.1),
                                      ("csv",), emit_interval=0.2, clock="wall")

    th = threading.Thread(target=consume)
    th.start()
    os.write(w, data)                      # todos los paquetes; la tuberia sigue abierta
    csv_path = out / "s.csv"
    deadline = time.time() + 15
    seen = []
    while time.time() < deadline:
        if csv_path.exists():
            seen = read_csv(csv_path)
            if len(seen) == 2:
                break
        time.sleep(0.1)
    still_open = th.is_alive()
    os.close(w)                            # fin del flujo
    th.join(20)
    assert still_open, "el extractor termino antes de cerrar la tuberia"
    assert len(seen) == 2, "los flujos no se emitieron mientras la tuberia seguia abierta"
    reasons = sorted(x["Close Reason"] for x in seen)
    assert reasons == ["fin", "idle"]       # TCP por FIN (+margen); UDP por inactividad con reloj de pared
    m = result["meta"]
    assert m["flows"]["emitted"] == 2 and m["packets"]["read"] == 12
    assert m["input"]["sha256"] is not None and m["input"]["size_bytes"] == len(data)
    assert len(read_csv(csv_path)) == 2


def test_tcpdump_pipe_into_live(tmp_path):
    """La tuberia real del sensor: `tcpdump -U -w - | extractor live --stdin`
    (aqui tcpdump lee un archivo en vez de una interfaz, para no necesitar root)."""
    import shutil
    import pytest
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        pytest.skip("tcpdump no instalado")
    p = _cap(tmp_path)
    ref, _ = v3(p, tmp_path / "file", capture_id="sensor")
    out = tmp_path / "live"
    td = subprocess.Popen([tcpdump, "-r", p, "-U", "-w", "-"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    proc = subprocess.run(
        [sys.executable, "-m", "extractor_v4", "live", "--stdin", "-o", str(out), "--name", "sensor",
         "--capture-id", "sensor", "--emit-interval", "0.2"],
        stdin=td.stdout, capture_output=True, cwd=DATASETS, timeout=120)
    td.wait()
    if td.returncode != 0:
        pytest.skip("tcpdump no pudo leer el archivo en este entorno")
    assert proc.returncode == 0, proc.stderr.decode()
    rows = read_csv(out / "sensor.csv")
    assert sorted(rows, key=_key) == sorted(ref, key=_key)

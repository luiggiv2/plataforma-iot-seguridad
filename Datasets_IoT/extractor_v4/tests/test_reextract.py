"""Reextraccion dirigida por cuotas: cuota por archivo, cuota de grupo, reanudacion."""
import csv
import json
import os

import pyarrow.parquet as pq
import pytest

from extractor_v4.cli import main
from extractor_v4.reextract import read_plan, run_plan

from .helpers import C, GOTHAM, S, eth, sha256, udp, write_pcap


def _udp_cap(path, n, base_port=1000, gap=0.01):
    # n flujos UDP de un paquete; cada uno cierra por inactividad cuando el reloj avanza
    pk = [(i * 130.0, eth(udp(C, S, base_port + i, 53, b"q" * 20))) for i in range(n)]
    return write_pcap(path, pk)


def _plan(path, rows):
    cols = ["pcap", "dataset", "label", "detailed_label", "quota", "group_quota", "max_packets"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return str(path)


def test_quotas_groups_resume_and_missing(tmp_path):
    a = _udp_cap(tmp_path / "a.pcap", 50)
    b = _udp_cap(tmp_path / "b.pcap", 50, 2000)
    c = _udp_cap(tmp_path / "c.pcap", 50, 3000)
    d = _udp_cap(tmp_path / "d.pcap", 10, 4000)
    hashes = {p: sha256(p) for p in (a, b, c, d)}
    plan = _plan(tmp_path / "plan.csv", [
        {"pcap": a, "dataset": "DS1", "label": "Malicious", "detailed_label": "DDoS", "quota": 20, "group_quota": 60},
        {"pcap": b, "dataset": "DS1", "label": "Malicious", "detailed_label": "DDoS", "group_quota": 60},
        {"pcap": c, "dataset": "DS1", "label": "Malicious", "detailed_label": "DDoS", "group_quota": 60},
        {"pcap": d, "dataset": "DS1", "label": "Benign", "detailed_label": "Benign"},
        {"pcap": str(tmp_path / "no_existe.pcap"), "dataset": "DS2", "label": "Benign"},
    ])
    out = str(tmp_path / "out")
    logs = []
    # primera pasada interrumpida tras 2 archivos
    s1 = run_plan(plan, out, max_files=2, log=logs.append)
    assert s1["done"] == 2 and s1["pending"] == 1 and s1["missing"] == 1
    man = list(csv.DictReader(open(s1["manifest"])))
    assert [m["status"] for m in man] == ["done_partial", "done_partial", "skipped_group_full", "pending", "missing"]
    # a: cuota 20 -> se corta al cerrar 20 flujos; b: resto del grupo (40)
    assert int(man[0]["flows_counted"]) == 20 and man[0]["read_whole_file"] == "False"
    assert int(man[0]["packets_read"]) < 50
    assert int(man[1]["flows_counted"]) == 40 and int(man[1]["group_total_after"]) == 60
    assert man[0]["sha256"] == hashes[a]
    t = pq.read_table(man[0]["output_parquet"])
    assert set(t.column("Label").to_pylist()) == {"Malicious"} and set(t.column("Detailed_Label").to_pylist()) == {"DDoS"}
    assert t.num_rows == 20 and "cut" not in t.column("Close Reason").to_pylist()      # cuota exacta, sin truncados
    # con keep_cut los flujos abiertos al cortar se escriben marcados y no cuentan
    sk = run_plan(plan, str(tmp_path / "out_cut"), max_files=1, log=logs.append, keep_cut=True)
    mk = list(csv.DictReader(open(sk["manifest"])))[0]
    tk = pq.read_table(mk["output_parquet"])
    assert int(mk["flows_counted"]) == 20 and int(mk["flows_cut"]) == 1 and tk.num_rows == 21
    assert tk.column("Close Reason").to_pylist().count("cut") == 1
    mt = {m["output_parquet"]: os.stat(m["output_parquet"]).st_mtime_ns for m in man[:2]}

    # segunda pasada: reanuda; no repite a ni b, procesa d; el grupo DDoS sigue lleno
    s2 = run_plan(plan, out, log=logs.append)
    assert s2["resumed"] == 2 and s2["done"] == 1 and s2["skipped_group_full"] == 1 and s2["missing"] == 1
    man2 = list(csv.DictReader(open(s2["manifest"])))
    assert [m["status"] for m in man2] == ["done_partial", "done_partial", "skipped_group_full", "done", "missing"]
    assert int(man2[3]["flows_counted"]) == 10 and man2[3]["read_whole_file"] == "True"
    assert {p: os.stat(p).st_mtime_ns for p in mt} == mt             # no se reescribieron
    assert s2["groups"] == {"DS1|Benign|Benign": 10, "DS1|Malicious|DDoS": 60}
    # tercera pasada: nada que hacer
    s3 = run_plan(plan, out, log=logs.append)
    assert s3["resumed"] == 3 and s3["done"] == 0
    # las entradas siguen intactas
    assert {p: sha256(p) for p in hashes} == hashes
    assert json.load(open(s3["state"]))["extractor_version"] == "4.1.0"


def test_plan_validation(tmp_path):
    p = tmp_path / "plan.csv"
    p.write_text("pcap,label\nx.pcap,\n")
    with pytest.raises(ValueError):
        read_plan(str(p))
    p.write_text("pcap,label,quota\nsub/x.pcap,Benign,5\n#comentario,,\n")
    rows = read_plan(str(p), pcap_root="/Volumes/disco")
    assert len(rows) == 1 and rows[0]["pcap"] == "/Volumes/disco/sub/x.pcap" and rows[0]["quota"] == 5
    assert rows[0]["group"] == "sin_dataset|Benign|Benign"


def test_cli_reextract_on_local_gotham(tmp_path, capsys):
    files = [("Metasploit_prueba.pcap", "Malicious", "Metasploit", 500),
             ("benigno1h.pcap", "Benign", "Benign", 300),
             ("DOS_Prueba.pcap", "Malicious", "DoS", "")]
    if not all(os.path.exists(os.path.join(GOTHAM, f[0])) for f in files):
        pytest.skip("GothAM no disponible")
    plan = _plan(tmp_path / "plan.csv", [
        {"pcap": f, "dataset": "GothAM", "label": l, "detailed_label": d, "quota": q} for f, l, d, q in files])
    out = str(tmp_path / "out")
    rc = main(["reextract", "--plan", plan, "-o", out, "--pcap-root", GOTHAM, "--format", "parquet,csv"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["done"] == 3 and summary["error"] == 0
    man = list(csv.DictReader(open(summary["manifest"])))
    assert int(man[0]["flows_counted"]) == 500 and man[0]["read_whole_file"] == "False"
    assert int(man[1]["flows_counted"]) == 300
    assert man[2]["status"] == "done"
    for m in man:
        t = pq.read_table(m["output_parquet"])
        assert t.num_rows == int(m["flows_emitted"])
        assert set(t.column("Detailed_Label").to_pylist()) == {m["detailed_label"]}
    rc = main(["reextract", "--plan", plan, "-o", out, "--pcap-root", GOTHAM, "--format", "parquet,csv"])
    assert json.loads(capsys.readouterr().out)["resumed"] == 3

"""Etiquetado por archivo, por reglas (IP/puerto/ventana) y gancho propio."""
import json

import pytest

from extractor_v4.extractor import extract_file
from extractor_v4.labeling import (ConnLogLabeler, FileLabeler, RuleLabeler, build_labeler, load_labeler,
                                   row_dict)

from .helpers import C, S, T0, as_eth, eth, read_csv, scenario_handshake, udp, write_pcap

ATTACKER = "10.0.0.66"


def _cap(tmp_path):
    pk = as_eth(scenario_handshake())                                            # benigno, t = 0
    pk += [(10.0 + i, eth(udp(ATTACKER, S, 3000 + i, 23, b"x" * 5))) for i in range(3)]   # ataque, t = 10..12
    pk += [(50.0, eth(udp(ATTACKER, S, 4000, 23, b"x" * 5)))]                    # misma IP, fuera de ventana
    pk += [(60.0, eth(udp(C, S, 5000, 1900, b"x" * 5)))]
    return write_pcap(tmp_path / "esc.pcap", pk)


def test_file_label(tmp_path):
    p = _cap(tmp_path)
    for mode in ("cicflow_base_v3", "legacy_v2"):
        m = extract_file(p, str(tmp_path / mode), mode=mode, formats=("csv",),
                         labeler=FileLabeler("Malicious", "DDoS-UDP"))
        rows = read_csv(m["outputs"]["csv"])
        assert len(rows) == 6
        assert {(r["Label"], r["Detailed_Label"]) for r in rows} == {("Malicious", "DDoS-UDP")}
        assert m["labeling"] == {"type": "file", "label": "Malicious", "detailed_label": "DDoS-UDP"}


def test_rules_by_ip_port_and_time_window(tmp_path):
    p = _cap(tmp_path)
    spec = {
        "default": {"label": "Benign", "detailed_label": "Benign"},
        "rules": [
            {"any_ip": ATTACKER, "dst_port": 23, "protocol": 17,
             "t_start": T0 + 9, "t_end": "2023-11-14T22:13:35Z",          # T0 + 15 s
             "label": "Malicious", "detailed_label": "Mirai-telnet"},
            {"dst_port": "1900-1901", "label": "Benign", "detailed_label": "SSDP"},
        ],
    }
    rules = tmp_path / "reglas.json"
    rules.write_text(json.dumps(spec))
    for mode in ("cicflow_base_v3", "legacy_v2"):
        lab = RuleLabeler.from_json(str(rules), mode)
        m = extract_file(p, str(tmp_path / mode), mode=mode, formats=("csv",), labeler=lab)
        rows = read_csv(m["outputs"]["csv"])
        got = sorted((r["Src IP"], int(r["Src Port"]), r["Label"], r["Detailed_Label"]) for r in rows)
        assert got == sorted([
            (C, 40000, "Benign", "Benign"),
            (ATTACKER, 3000, "Malicious", "Mirai-telnet"),
            (ATTACKER, 3001, "Malicious", "Mirai-telnet"),
            (ATTACKER, 3002, "Malicious", "Mirai-telnet"),
            (ATTACKER, 4000, "Benign", "Benign"),          # fuera de la ventana temporal
            (C, 5000, "Benign", "SSDP"),
        ]), mode
        assert [r["hits"] for r in m["labeling"]["rules"]] == [3, 1]
        assert m["labeling"]["default_hits"] == 2


def custom_labeler(row, start_s=None):
    d = row_dict(row)
    return ("Big", "Big") if d["Tot Fwd Pkts"] > 1 else ("Small", "Small")


def test_hook_and_cli_builder(tmp_path):
    p = _cap(tmp_path)
    lab = load_labeler("extractor_v4.tests.test_labeling:custom_labeler")
    m = extract_file(p, str(tmp_path / "o"), formats=("csv",), labeler=lab)
    rows = read_csv(m["outputs"]["csv"])
    assert sorted(r["Label"] for r in rows) == ["Big"] + ["Small"] * 5
    assert build_labeler() is None
    assert isinstance(build_labeler(label="X"), FileLabeler)
    with pytest.raises(ValueError):
        build_labeler(label="X", rules_path="y.json")
    with pytest.raises(ValueError):
        RuleLabeler([{"src_ipp": "1.2.3.4", "label": "x"}])
    # implementado el 2026-11-15 (connlog.py); con una ruta inexistente falla al abrirla
    with pytest.raises(FileNotFoundError):
        ConnLogLabeler(str(tmp_path / "no_existe.conn.log.labeled"))

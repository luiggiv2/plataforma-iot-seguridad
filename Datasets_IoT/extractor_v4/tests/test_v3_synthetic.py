"""PCAP sinteticos con valores esperados calculados a mano (contrato cicflow_base_v3)."""
import math
import struct

import numpy as np
import pytest

from extractor_v4.contract import V3_BASE_FEATURES, V3_INDICATORS, V3_NAMES, V3_RATE_COLUMNS
from extractor_v4.flow_v3 import FlowConfig

from .helpers import (C, F_ACK, F_PSH, F_RST, F_SYN, MAC_C, MAC_S, S, T0, arp_frame, as_eth, as_sll,
                      eth, frame_dir, icmp_echo, ip4, legacy, num, scenario_handshake, tcp, udp, udp6,
                      v3, write_pcap)

APPROX = dict(rel=1e-9, abs=1e-9)


def expect(row, **cols):
    for name, val in cols.items():
        name = name.replace("__", "/")
        got = row[name]
        if isinstance(val, str):
            assert got == val, (name, got, val)
        else:
            assert float(got) == pytest.approx(val, **APPROX), (name, got, val)


def E(row, d):
    for name, val in d.items():
        if isinstance(val, str):
            assert row[name] == val, (name, row[name], val)
        else:
            assert float(row[name]) == pytest.approx(val, **APPROX), (name, row[name], val)


# --------------------------------------------------------------------------
# TCP completo: handshake, datos, FIN en ambos sentidos
# --------------------------------------------------------------------------
HANDSHAKE_EXPECTED = {
    "Flow ID": "10.0.0.1-10.0.0.2-40000-80-6",
    "Src IP": "10.0.0.1", "Src Port": 40000, "Dst IP": "10.0.0.2", "Dst Port": 80, "Protocol": 6,
    "Timestamp": "2023-11-14T22:13:20.000000Z",
    "Flow Duration": 220000.0,
    "Tot Fwd Pkts": 6, "Tot Bwd Pkts": 5,
    # payload forward: [0,0,100,0,0,0]; backward: [0,0,300,500,0]
    "TotLen Fwd Pkts": 100.0, "TotLen Bwd Pkts": 800.0,
    "Fwd Pkt Len Max": 100.0, "Fwd Pkt Len Min": 0.0, "Fwd Pkt Len Mean": 100 / 6,
    "Fwd Pkt Len Std": math.sqrt(50000 / 30),            # muestral (ddof=1)
    "Bwd Pkt Len Max": 500.0, "Bwd Pkt Len Min": 0.0, "Bwd Pkt Len Mean": 160.0,
    "Bwd Pkt Len Std": math.sqrt(53000),
    "Flow Byts/s": 900 / 0.22, "Flow Pkts/s": 11 / 0.22,
    # IAT del flujo (us): 10k,10k,10k,20k,10k,10k,30k,100k,10k,10k
    "Flow IAT Mean": 22000.0, "Flow IAT Std": math.sqrt(7.16e10 / 90),
    "Flow IAT Max": 100000.0, "Flow IAT Min": 10000.0,
    # forward en 0,20,30,100,200,220 ms -> 20k,10k,70k,100k,20k
    "Fwd IAT Tot": 220000.0, "Fwd IAT Mean": 44000.0, "Fwd IAT Std": math.sqrt(1.53e9),
    "Fwd IAT Max": 100000.0, "Fwd IAT Min": 10000.0,
    # backward en 10,50,60,70,210 ms -> 40k,10k,10k,140k
    "Bwd IAT Tot": 200000.0, "Bwd IAT Mean": 50000.0, "Bwd IAT Std": math.sqrt(3.8e9),
    "Bwd IAT Max": 140000.0, "Bwd IAT Min": 10000.0,
    "Fwd PSH Flags": 1, "Bwd PSH Flags": 2, "Fwd URG Flags": 0, "Bwd URG Flags": 0,
    "Fwd Header Len": 24 + 5 * 20, "Bwd Header Len": 24 + 4 * 20,   # solo TCP
    "Fwd Pkts/s": 6 / 0.22, "Bwd Pkts/s": 5 / 0.22,
    "Pkt Len Min": 0.0, "Pkt Len Max": 500.0, "Pkt Len Mean": 900 / 11,
    "Pkt Len Std": math.sqrt(3040000 / 110), "Pkt Len Var": 3040000 / 110,
    "FIN Flag Cnt": 2, "SYN Flag Cnt": 2, "RST Flag Cnt": 0, "PSH Flag Cnt": 3,
    "ACK Flag Cnt": 10, "URG Flag Cnt": 0, "CWE Flag Count": 0, "ECE Flag Cnt": 0,
    "Down/Up Ratio": 5 / 6, "Pkt Size Avg": 900 / 11,
    "Fwd Seg Size Avg": 100 / 6, "Bwd Seg Size Avg": 160.0,
    "Fwd Byts/b Avg": 0.0, "Fwd Pkts/b Avg": 0.0, "Fwd Blk Rate Avg": 0.0,
    "Bwd Byts/b Avg": 0.0, "Bwd Pkts/b Avg": 0.0, "Bwd Blk Rate Avg": 0.0,
    "Subflow Fwd Pkts": 6.0, "Subflow Fwd Byts": 100.0, "Subflow Bwd Pkts": 5.0, "Subflow Bwd Byts": 800.0,
    "Init Fwd Win Byts": 64240, "Init Bwd Win Byts": 65535,
    "Fwd Act Data Pkts": 1, "Fwd Seg Size Min": 20,
    "Active Mean": 220000.0, "Active Std": 0.0, "Active Max": 220000.0, "Active Min": 220000.0,
    "Idle Mean": 0.0, "Idle Std": 0.0, "Idle Max": 0.0, "Idle Min": 0.0,
    "is_single_packet": 0, "is_zero_duration": 0,
    "Fwd L3 Hdr Len": 120, "Bwd L3 Hdr Len": 100,
    "Fwd IP Byts": 124 + 120 + 100, "Bwd IP Byts": 104 + 100 + 800,
    "Fwd IP Pkt Len Max": 140.0, "Fwd IP Pkt Len Min": 40.0, "Fwd IP Pkt Len Mean": 344 / 6,
    "Bwd IP Pkt Len Max": 540.0, "Bwd IP Pkt Len Min": 40.0, "Bwd IP Pkt Len Mean": 1004 / 5,
    "Subflow Count": 1, "Fwd Bulk Count": 0, "Bwd Bulk Count": 0, "Frag Pkts": 0,
    "IP Version": 4, "Flow Start Us": T0 * 1_000_000, "Flow End Us": T0 * 1_000_000 + 220000,
    "Close Reason": "fin", "extractor_version": "4.1.0", "contract_version": "cicflow_base_v3@3.1.0",
    "Label": "", "Detailed_Label": "",
}


def test_tcp_handshake_fin_all_columns(tmp_path):
    p = write_pcap(tmp_path / "hs.pcap", as_eth(scenario_handshake()))
    rows, meta = v3(p, tmp_path / "o")
    assert len(rows) == 1
    r = rows[0]
    assert list(r.keys()) == V3_NAMES
    E(r, HANDSHAKE_EXPECTED)
    E(r, {"Fwd Frame Byts": 344 + 6 * 14, "Bwd Frame Byts": 1004 + 5 * 14, "Link Hdr Len": 14,
          "Src MAC": "02:00:00:00:00:01", "Dst MAC": "02:00:00:00:00:02", "Capture ID": "hs"})
    # todas las columnas del contrato estan cubiertas por un valor esperado
    covered = set(HANDSHAKE_EXPECTED) | {"Fwd Frame Byts", "Bwd Frame Byts", "Link Hdr Len", "Src MAC",
                                         "Dst MAC", "Capture ID", "Fwd IP Pkt Len Std", "Bwd IP Pkt Len Std"}
    assert covered == set(V3_NAMES)
    assert meta["flows"]["close_reasons"] == {"fin": 1}
    assert meta["packets"] == {"read": 11, "used": 11, "dropped": {}, "dropped_total": 0}


def test_ethernet_and_sll_give_same_features(tmp_path):
    """El mismo trafico con cabecera Ethernet y con Linux SLL da las mismas
    caracteristicas; solo cambian las columnas de trama. En legacy_v2 no."""
    pe = write_pcap(tmp_path / "e.pcap", as_eth(scenario_handshake()))
    ps = write_pcap(tmp_path / "s.pcap", as_sll(scenario_handshake()), linktype=113)
    re_, _ = v3(pe, tmp_path / "oe")
    rs_, _ = v3(ps, tmp_path / "os")
    a, b = re_[0], rs_[0]
    for col in V3_BASE_FEATURES + V3_INDICATORS + ["Fwd L3 Hdr Len", "Fwd IP Byts", "Bwd IP Byts", "Src MAC", "Dst MAC"]:
        assert a[col] == b[col], col
    E(b, HANDSHAKE_EXPECTED)
    assert int(b["Link Hdr Len"]) == 16 and int(b["Fwd Frame Byts"]) == 344 + 6 * 16
    le, _ = legacy(pe, tmp_path / "le")
    ls, _ = legacy(ps, tmp_path / "ls")
    assert float(ls[0]["TotLen Fwd Pkts"]) - float(le[0]["TotLen Fwd Pkts"]) == 6 * 2   # X2: depende del enlace
    assert float(le[0]["Fwd Pkt Len Min"]) == 54.0     # un ACK puro "mide" 54 en el legado
    assert float(re_[0]["Fwd Pkt Len Min"]) == 0.0


def test_legacy_semantics_can_be_rebuilt_from_v3_columns(tmp_path):
    p = write_pcap(tmp_path / "hs.pcap", as_eth(scenario_handshake()))
    r, _ = v3(p, tmp_path / "o")
    l, _ = legacy(p, tmp_path / "l")
    r, l = r[0], l[0]
    assert int(r["Fwd Frame Byts"]) == int(l["TotLen Fwd Pkts"])
    assert int(r["Bwd Frame Byts"]) == int(l["TotLen Bwd Pkts"])
    assert int(r["Fwd Header Len"]) + int(r["Fwd L3 Hdr Len"]) == int(l["Fwd Header Len"])
    assert int(r["Bwd Header Len"]) + int(r["Bwd L3 Hdr Len"]) == int(l["Bwd Header Len"])
    assert float(r["Fwd IP Pkt Len Min"]) + int(r["Link Hdr Len"]) == float(l["Fwd Pkt Len Min"])
    assert float(r["Fwd IP Pkt Len Max"]) + int(r["Link Hdr Len"]) == float(l["Fwd Pkt Len Max"])
    assert int(l["Fwd Seg Size Min"]) == 40 and int(r["Fwd Seg Size Min"]) == 20   # X8


# --------------------------------------------------------------------------
# Cierre por FIN / RST / SYN nuevo (X7)
# --------------------------------------------------------------------------
def test_port_reuse_after_fin_is_two_flows(tmp_path):
    pk = scenario_handshake() + scenario_handshake(base=6.0, isn=9000)
    p = write_pcap(tmp_path / "reuse.pcap", as_eth(pk))
    rows, meta = v3(p, tmp_path / "o")
    assert len(rows) == 2
    for r in rows:
        E(r, {k: v for k, v in HANDSHAKE_EXPECTED.items()
              if k not in ("Timestamp", "Flow Start Us", "Flow End Us")})
    assert rows[1]["Timestamp"] == "2023-11-14T22:13:26.000000Z"
    assert meta["flows"]["close_reasons"] == {"fin": 2}
    # el extractor legado funde las dos conexiones (y asi lo reproduce legacy_v2)
    lrows, _ = legacy(p, tmp_path / "l")
    assert len(lrows) == 1 and int(lrows[0]["Tot Fwd Pkts"]) == 12
    # con el cierre TCP desactivado, v3 tambien las funde
    rows2, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(tcp_close=False, split_on_new_syn=False))
    assert len(rows2) == 1 and int(rows2[0]["Tot Fwd Pkts"]) == 12
    E(rows2[0], {"Idle Mean": 5780000.0, "Subflow Count": 2, "Subflow Fwd Pkts": 6.0,
                 "Active Mean": 220000.0, "Active Std": 0.0})


def test_rst_closes_and_linger_absorbs_tail(tmp_path):
    pk = [
        (0.000, tcp(C, S, 40001, 23, F_SYN, seq=1, win=512)),
        (0.001, tcp(S, C, 23, 40001, F_RST | F_ACK, win=0)),
        (0.500, tcp(S, C, 23, 40001, F_RST, win=0)),        # cola dentro del margen de 1 s
        (3.000, tcp(C, S, 40001, 23, F_ACK)),               # fuera del margen: flujo nuevo
    ]
    p = write_pcap(tmp_path / "rst.pcap", as_eth(pk))
    rows, meta = v3(p, tmp_path / "o")
    assert len(rows) == 2
    E(rows[0], {"Tot Fwd Pkts": 1, "Tot Bwd Pkts": 2, "RST Flag Cnt": 2, "SYN Flag Cnt": 1,
                "Close Reason": "rst", "Flow Duration": 500000.0, "Init Fwd Win Byts": 512,
                "Init Bwd Win Byts": 0, "TotLen Fwd Pkts": 0.0, "Pkt Len Max": 0.0})
    E(rows[1], {"Tot Fwd Pkts": 1, "Tot Bwd Pkts": 0, "Close Reason": "eof", "is_single_packet": 1,
                "Init Bwd Win Byts": -1})
    assert meta["flows"]["close_reasons"] == {"eof": 1, "rst": 1}


def test_new_syn_split_is_opt_in_and_ignores_retransmissions(tmp_path):
    pk = [
        (0.0, tcp(C, S, 40002, 80, F_SYN, seq=111)),
        (1.0, tcp(C, S, 40002, 80, F_SYN, seq=111)),                 # retransmision: mismo flujo
        (1.1, tcp(S, C, 80, 40002, F_SYN | F_ACK, seq=7)),
        (1.2, tcp(C, S, 40002, 80, F_ACK | F_PSH, b"x" * 10)),
        (10.0, tcp(C, S, 40002, 80, F_SYN, seq=999)),                # otra conexion, sin FIN previo
        (10.1, tcp(S, C, 80, 40002, F_SYN | F_ACK, seq=8)),
    ]
    p = write_pcap(tmp_path / "syn.pcap", as_eth(pk))
    # contrato 3.1.0: por defecto no se parte
    rows, _ = v3(p, tmp_path / "o")
    assert len(rows) == 1
    rows, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(split_on_new_syn=True))
    assert [(int(r["Tot Fwd Pkts"]), int(r["Tot Bwd Pkts"]), r["Close Reason"]) for r in rows] == \
        [(3, 1, "syn_reuse"), (1, 1, "eof")]


def test_syn_flood_reusing_tuple_stays_one_flow_by_default(tmp_path):
    # Como DDoS-SYN_Flood de CICIoT2023: la misma 5-tupla con SYN de secuencia distinta y sin respuesta
    pk = [(0.5 * i, tcp(C, S, 40003, 80, F_SYN, seq=1000 + i)) for i in range(20)]
    p = write_pcap(tmp_path / "flood.pcap", as_eth(pk))
    rows, meta = v3(p, tmp_path / "o")
    assert len(rows) == 1
    E(rows[0], {"Tot Fwd Pkts": 20, "Tot Bwd Pkts": 0, "SYN Flag Cnt": 20, "Close Reason": "eof"})
    assert meta["params"]["split_on_new_syn"] is False and meta["params"]["contract_defaults"] is True
    rows, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(split_on_new_syn=True))
    assert len(rows) == 20 and all(int(r["Tot Fwd Pkts"]) == 1 for r in rows)


# --------------------------------------------------------------------------
# Un paquete, duracion cero (X4)
# --------------------------------------------------------------------------
def test_udp_single_packet_has_sane_rates(tmp_path):
    p = write_pcap(tmp_path / "dns.pcap", [(0.0, eth(udp(C, "8.8.8.8", 5353, 53, b"q" * 33)))])
    rows, meta = v3(p, tmp_path / "o")
    assert len(rows) == 1
    r = rows[0]
    E(r, {"Protocol": 17, "Src Port": 5353, "Dst Port": 53, "Tot Fwd Pkts": 1, "Tot Bwd Pkts": 0,
          "TotLen Fwd Pkts": 33.0, "Fwd Pkt Len Max": 33.0, "Fwd Pkt Len Min": 33.0, "Fwd Pkt Len Std": 0.0,
          "Flow Duration": 0.0, "Flow Byts/s": 0.0, "Flow Pkts/s": 0.0, "Fwd Pkts/s": 0.0, "Bwd Pkts/s": 0.0,
          "is_single_packet": 1, "is_zero_duration": 1, "Init Fwd Win Byts": -1, "Init Bwd Win Byts": -1,
          "Fwd Header Len": 8, "Fwd Seg Size Min": 8, "Fwd Act Data Pkts": 1, "Fwd L3 Hdr Len": 20,
          "Fwd IP Byts": 61, "Fwd Frame Byts": 75, "Pkt Len Var": 0.0, "Down/Up Ratio": 0.0,
          "Subflow Fwd Pkts": 1.0, "Close Reason": "eof"})
    # ninguna caracteristica supera un limite fisico razonable
    for col in V3_BASE_FEATURES:
        assert abs(float(r[col])) <= 65535, col
    assert meta["flows"]["single_packet_flows"] == 1
    # el legado da 75 bytes / 1e-9 s
    l, _ = legacy(p, tmp_path / "l")
    assert float(l[0]["Flow Byts/s"]) == pytest.approx(75 / 1e-9)
    assert float(l[0]["Flow Pkts/s"]) == pytest.approx(1e9)


def test_zero_duration_nan_option_and_two_packets_same_timestamp(tmp_path):
    pk = [(0.0, eth(udp(C, S, 1000, 2000, b"a" * 10))), (0.0, eth(udp(C, S, 1000, 2000, b"a" * 30)))]
    p = write_pcap(tmp_path / "z.pcap", pk)
    r, _ = v3(p, tmp_path / "o")
    E(r[0], {"Tot Fwd Pkts": 2, "is_single_packet": 0, "is_zero_duration": 1, "Flow Byts/s": 0.0,
             "Fwd Pkt Len Std": math.sqrt(200.0), "Flow IAT Mean": 0.0})
    r, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(zero_duration_rates="nan"))
    for col in V3_RATE_COLUMNS:
        assert math.isnan(float(r[0][col]))


# --------------------------------------------------------------------------
# ddof (X3)
# --------------------------------------------------------------------------
def test_ddof_is_configurable_and_matches_numpy(tmp_path):
    lens = [10, 50, 200]
    pk = [(i * 0.5, eth(udp(C, S, 1000, 2000, b"a" * n))) for i, n in enumerate(lens)]
    p = write_pcap(tmp_path / "d.pcap", pk)
    r1, m1 = v3(p, tmp_path / "o1")
    r0, m0 = v3(p, tmp_path / "o0", cfg=FlowConfig(ddof=0))
    assert m1["params"]["ddof"] == 1 and m1["params"]["contract_defaults"] is True
    assert m0["params"]["ddof"] == 0 and m0["params"]["contract_defaults"] is False
    assert float(r1[0]["Fwd Pkt Len Std"]) == pytest.approx(np.std(lens, ddof=1))
    assert float(r0[0]["Fwd Pkt Len Std"]) == pytest.approx(np.std(lens, ddof=0))
    assert float(r1[0]["Pkt Len Var"]) == pytest.approx(np.var(lens, ddof=1))
    assert float(r0[0]["Pkt Len Var"]) == pytest.approx(np.var(lens, ddof=0))
    # conversion a posteriori con n: std1 = std0 * sqrt(n / (n - 1))
    assert float(r1[0]["Fwd Pkt Len Std"]) == pytest.approx(float(r0[0]["Fwd Pkt Len Std"]) * math.sqrt(3 / 2))
    # dos IAT iguales de 0.5 s: std 0 en ambos
    assert float(r1[0]["Flow IAT Std"]) == 0.0
    # el legado es poblacional
    l, _ = legacy(p, tmp_path / "l")
    assert float(l[0]["Fwd Pkt Len Std"]) == pytest.approx(np.std([n + 42 for n in lens], ddof=0))


# --------------------------------------------------------------------------
# ICMP, IPv6, fragmentos, ARP
# --------------------------------------------------------------------------
def test_icmp_echo_pair(tmp_path):
    pk = [(0.0, eth(icmp_echo(C, S))), (0.002, eth(icmp_echo(S, C, reply=True), MAC_S, MAC_C))]
    p = write_pcap(tmp_path / "icmp.pcap", pk)
    r, _ = v3(p, tmp_path / "o")
    assert len(r) == 1
    E(r[0], {"Flow ID": "10.0.0.1-10.0.0.2-0-0-1", "Protocol": 1, "Src Port": 0, "Dst Port": 0,
             "Tot Fwd Pkts": 1, "Tot Bwd Pkts": 1, "TotLen Fwd Pkts": 56.0, "TotLen Bwd Pkts": 56.0,
             "Fwd Header Len": 8, "Bwd Header Len": 8, "Fwd Seg Size Min": 8, "Flow Duration": 2000.0,
             "Flow Byts/s": 112 / 0.002, "Flow Pkts/s": 1000.0, "Init Fwd Win Byts": -1,
             "Fwd IP Byts": 84, "Down/Up Ratio": 1.0, "is_single_packet": 0})


def test_ipv6_udp(tmp_path):
    a, b = "fe80::1", "2001:db8::2"
    pk = [(0.0, eth(udp6(a, b, 546, 547, b"x" * 20))), (1.0, eth(udp6(b, a, 547, 546, b"y" * 40), MAC_S, MAC_C))]
    p = write_pcap(tmp_path / "v6.pcap", pk)
    r, _ = v3(p, tmp_path / "o")
    assert len(r) == 1
    E(r[0], {"Src IP": "fe80::1", "Dst IP": "2001:db8::2", "Flow ID": "fe80::1-2001:db8::2-546-547-17",
             "IP Version": 6, "Protocol": 17, "TotLen Fwd Pkts": 20.0, "TotLen Bwd Pkts": 40.0,
             "Fwd L3 Hdr Len": 40, "Bwd L3 Hdr Len": 40, "Fwd IP Byts": 68, "Bwd IP Byts": 88,
             "Fwd Frame Byts": 82, "Flow Duration": 1e6, "Flow Byts/s": 60.0, "Flow Pkts/s": 2.0})


def test_ipv4_fragments_join_the_flow_of_the_first_fragment(tmp_path):
    payload = b"z" * 2000
    udph = struct.pack(">HHHH", 7000, 9000, 8 + 2000, 0)
    first = ip4(C, S, 17, udph + payload[:1472], id=77, mf=1)        # MF, desplazamiento 0
    second = ip4(C, S, 17, payload[1472:], id=77, offset=1480 // 8)           # desplazamiento 1480
    orphan = ip4(C, S, 17, b"o" * 100, id=99, offset=50)                      # sin primer fragmento
    pk = [(0.0, eth(first)), (0.001, eth(second)), (0.5, eth(orphan))]
    p = write_pcap(tmp_path / "frag.pcap", pk)
    r, meta = v3(p, tmp_path / "o")
    by = {x["Flow ID"]: x for x in r}
    f = by["10.0.0.1-10.0.0.2-7000-9000-17"]
    E(f, {"Tot Fwd Pkts": 2, "TotLen Fwd Pkts": 2000.0, "Fwd Pkt Len Max": 1472.0, "Fwd Pkt Len Min": 528.0,
          "Frag Pkts": 2, "Fwd Header Len": 8, "Fwd Seg Size Min": 8, "Fwd IP Byts": 1500 + 548,
          "Fwd L3 Hdr Len": 40})
    o = by["10.0.0.1-10.0.0.2-0-0-17"]
    E(o, {"Tot Fwd Pkts": 1, "TotLen Fwd Pkts": 100.0, "Frag Pkts": 1, "Fwd Seg Size Min": 0})
    assert meta["flows"]["frag_packets"] == 3 and meta["flows"]["frag_unmapped"] == 1


def test_arp_and_garbage_are_counted_not_silently_lost(tmp_path):
    lldp = MAC_S + MAC_C + b"\x88\xcc" + b"\x00" * 30
    short_tcp = eth(tcp(C, S, 1, 2, F_SYN))[:14 + 20 + 10]     # cabecera TCP cortada por snaplen
    pk = [(0.0, arp_frame()), (0.1, lldp), (0.2, short_tcp), (0.3, b"\x00" * 5),
          (0.4, eth(udp(C, S, 1, 2, b"ok")))]
    p = write_pcap(tmp_path / "mix.pcap", pk)
    r, meta = v3(p, tmp_path / "o")
    assert len(r) == 1
    assert meta["packets"]["read"] == 5 and meta["packets"]["used"] == 1
    assert meta["packets"]["dropped"] == {"arp": 1, "non_ip": 1, "truncated_l4": 1, "truncated_link": 1}
    assert meta["packets"]["dropped_total"] == 4


def test_payload_ignores_ethernet_padding(tmp_path):
    """Un ACK de 54 bytes rellenado a 60 por Ethernet sigue teniendo payload 0."""
    frame = eth(tcp(C, S, 5, 6, F_ACK)) + b"\x00" * 6
    p = write_pcap(tmp_path / "pad.pcap", [(0.0, frame)])
    r, _ = v3(p, tmp_path / "o")
    E(r[0], {"TotLen Fwd Pkts": 0.0, "Fwd Frame Byts": 60, "Fwd IP Byts": 40, "Fwd Act Data Pkts": 0})


# --------------------------------------------------------------------------
# Expiracion: inactividad y tiempo activo
# --------------------------------------------------------------------------
def test_idle_timeout_and_idle_active_columns(tmp_path):
    mk = lambda t: (t, eth(udp(C, S, 1000, 2000, b"a" * 10)))
    p = write_pcap(tmp_path / "idle.pcap", [mk(0.0), mk(1.0), mk(101.0), mk(231.5)])
    r, meta = v3(p, tmp_path / "o")
    assert len(r) == 2                      # 130,5 s > 120 s parte el flujo
    E(r[0], {"Tot Fwd Pkts": 3, "Flow Duration": 101e6, "Close Reason": "idle",
             "Active Mean": 1e6, "Active Max": 1e6, "Active Min": 1e6, "Active Std": 0.0,
             "Idle Mean": 100e6, "Idle Max": 100e6, "Idle Min": 100e6, "Idle Std": 0.0,
             "Subflow Count": 2, "Subflow Fwd Pkts": 1.5, "Subflow Fwd Byts": 15.0,
             "Flow IAT Mean": 50.5e6, "Flow IAT Max": 100e6, "Flow IAT Min": 1e6,
             "Flow IAT Std": math.sqrt(((1e6 - 50.5e6) ** 2 + (100e6 - 50.5e6) ** 2) / 1)})
    E(r[1], {"Tot Fwd Pkts": 1, "Close Reason": "eof"})
    r, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(idle_timeout_s=200))
    assert len(r) == 1


def test_active_timeout_cuts_long_flows(tmp_path):
    pk = [(float(t), eth(udp(C, S, 1000, 2000, b"a" * 10))) for t in range(26)]
    p = write_pcap(tmp_path / "act.pcap", pk)
    r, meta = v3(p, tmp_path / "o", cfg=FlowConfig(active_timeout_s=10))
    assert [int(x["Tot Fwd Pkts"]) for x in r] == [11, 11, 4]
    assert [x["Close Reason"] for x in r] == ["active", "active", "eof"]
    r, _ = v3(p, tmp_path / "o2", cfg=FlowConfig(active_timeout_s=0))
    assert [int(x["Tot Fwd Pkts"]) for x in r] == [26]


# --------------------------------------------------------------------------
# Bulk (X5) y subflow (X6)
# --------------------------------------------------------------------------
def test_bulk_definition_of_cicflowmeter(tmp_path):
    f = lambda t, n=100: (t, eth(udp(C, S, 1000, 2000, b"a" * n)))
    b = lambda t, n=40: (t, eth(udp(S, C, 2000, 1000, b"b" * n), MAC_S, MAC_C))
    pk = [f(0.00), f(0.01), f(0.02), f(0.03), f(0.04),     # rafaga forward de 5 paquetes
          b(0.05),                                          # dato del otro sentido: la corta
          f(0.06), f(0.07), f(0.08)]                        # solo 3: no llega a rafaga
    p = write_pcap(tmp_path / "bulk.pcap", pk)
    r, _ = v3(p, tmp_path / "o")
    E(r[0], {"Fwd Bulk Count": 1, "Fwd Byts/b Avg": 500.0, "Fwd Pkts/b Avg": 5.0,
             "Fwd Blk Rate Avg": 500 / 0.04, "Bwd Bulk Count": 0, "Bwd Byts/b Avg": 0.0,
             "Bwd Pkts/b Avg": 0.0, "Bwd Blk Rate Avg": 0.0, "Subflow Count": 1,
             "Subflow Fwd Pkts": 8.0, "Subflow Bwd Pkts": 1.0})
    # dos rafagas separadas por mas de 1 s
    pk = [f(0.00), f(0.01), f(0.02), f(0.03), f(2.00, 50), f(2.10, 50), f(2.20, 50), f(2.30, 50), f(2.40, 50)]
    p = write_pcap(tmp_path / "bulk2.pcap", pk)
    r, _ = v3(p, tmp_path / "o2")
    E(r[0], {"Fwd Bulk Count": 2, "Fwd Byts/b Avg": (400 + 250) / 2, "Fwd Pkts/b Avg": 4.5,
             "Fwd Blk Rate Avg": 650 / (0.03 + 0.40), "Subflow Count": 2, "Subflow Fwd Pkts": 4.5,
             "Subflow Fwd Byts": 325.0})
    # el legado deja bulk en 0 y subflow igual a los totales
    l, _ = legacy(p, tmp_path / "l")
    assert float(l[0]["Fwd Byts/b Avg"]) == 0.0 and int(l[0]["Subflow Fwd Pkts"]) == 9


# --------------------------------------------------------------------------
# Tabla acotada, VLAN, SLL2 e IPv6 fragmentado
# --------------------------------------------------------------------------
def test_table_cap_evicts_oldest_flows_without_losing_any(tmp_path):
    pk = [(i * 0.001, eth(udp(C, S, 1000 + i, 53, b"q" * 5))) for i in range(50)]
    p = write_pcap(tmp_path / "many.pcap", pk)
    r, meta = v3(p, tmp_path / "o", cfg=FlowConfig(max_active_flows=10))
    assert len(r) == 50 and sum(int(x["Tot Fwd Pkts"]) for x in r) == 50
    assert meta["flows"]["evictions"] > 0 and meta["flows"]["close_reasons"]["evicted"] > 0
    assert meta["params"]["contract_defaults"] is False


def test_vlan_sll2_and_ipv6_fragment_paths(tmp_path):
    from extractor_v4.parser import parse
    ip = udp(C, S, 1111, 2222, b"v" * 10)
    plain = eth(ip)
    vlan = plain[:12] + b"\x81\x00\x00\x64" + plain[12:]                 # etiqueta 802.1Q, VLAN 100
    a, b = parse(plain, 1), parse(vlan, 1)
    assert b[:13] == a[:13] and b[13] == 18 and a[13] == 14             # mismas cabeceras; enlace +4
    sll2 = struct.pack(">HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, MAC_C + b"\x00\x00") + bytes(ip)
    c = parse(sll2, 276)
    assert c[:13] == a[:13] and c[13] == 20 and c[14] == MAC_C and c[15] is None
    assert parse(bytes(ip), 101)[:13] == a[:13]                          # IP cruda
    assert parse(b"\x02\x00\x00\x00" + bytes(ip), 0)[:13] == a[:13]      # BSD loopback
    assert parse(plain, 105) == "unsupported_linktype"                   # 802.11 no soportado
    # IPv6 con cabecera de fragmento: primer fragmento (con UDP) y segundo (sin puertos)
    import socket
    s6, d6 = socket.inet_pton(socket.AF_INET6, "fe80::1"), socket.inet_pton(socket.AF_INET6, "fe80::2")
    udph = struct.pack(">HHHH", 500, 600, 8 + 40, 0)
    frag1 = struct.pack(">BBHI", 17, 0, 1, 0xABCD) + udph + b"p" * 24    # desplazamiento 0, M = 1
    frag2 = struct.pack(">BBHI", 17, 0, (32 // 8) << 3, 0xABCD) + b"p" * 16
    mk = lambda body: MAC_S + MAC_C + b"\x86\xdd" + struct.pack(">IHBB", 6 << 28, len(body), 44, 64) + s6 + d6 + body
    p = write_pcap(tmp_path / "f6.pcap", [(0.0, mk(frag1)), (0.001, mk(frag2))])
    r, meta = v3(p, tmp_path / "o")
    assert len(r) == 1
    E(r[0], {"Flow ID": "fe80::1-fe80::2-500-600-17", "Tot Fwd Pkts": 2, "TotLen Fwd Pkts": 40.0,
             "Frag Pkts": 2, "Fwd L3 Hdr Len": 96, "Fwd Header Len": 8, "Fwd IP Byts": 80 + 64, "IP Version": 6})
    assert meta["flows"]["frag_unmapped"] == 0

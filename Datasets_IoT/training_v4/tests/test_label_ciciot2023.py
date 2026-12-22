"""Reglas del etiquetado por atacante de CICIoT2023 sobre flujos sintéticos."""
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from training_v4 import label_ciciot2023 as L

ATT = L.ATTACKERS[0]
DEV1, DEV2, GW = "aa:00:00:00:00:01", "aa:00:00:00:00:02", "3c:18:a0:41:c3:a0"
ME, GWIP = "192.168.137.35", "192.168.137.1"


def _run(tmp_path, clase, flows):
    cols = {k: [] for k in ("Capture ID", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
                            "Flow Start Us", "Flow End Us", "Src MAC", "Dst MAC")}
    for i, (smac, sip, sport, dmac, dip, dport, proto) in enumerate(flows):
        for k, v in zip(cols, ("cap", f"f{i}", sip, sport, dip, dport, proto, i, i + 1, smac, dmac)):
            cols[k].append(v)
    path = tmp_path / f"{clase}.parquet"
    pq.write_table(pa.table(cols), path)
    rows = duckdb.sql(L.label_sql(str(path), clase, clase)).fetchall()
    names = [d[0] for d in duckdb.sql(L.label_sql(str(path), clase, clase)).description]
    return [dict(zip(names, r)) for r in rows]


def test_reglas_clase_general(tmp_path):
    flows = [
        (ATT, ME, 40000, DEV1, "192.168.137.50", 80, 6),             # ataque
        (DEV1, "192.168.137.50", 80, ATT, ME, 40001, 6),             # la víctima inicia hacia el atacante
        (ATT, ME, 1900, "01:00:5e:7f:ff:fa", "239.255.255.250", 1900, 17),  # SSDP propio
        (ATT, ME, 5000, GW, GWIP, 53, 17),                           # DNS propio
        (ATT, ME, 5001, GW, "8.8.8.8", 443, 6),                      # salida propia a Internet
        (ATT, "10.1.2.3", 5002, DEV1, "192.168.137.50", 53, 6),      # flood TCP al 53 con IP falsa: ataque
        (DEV1, "192.168.137.50", 6000, DEV2, "192.168.137.60", 8009, 6),  # fondo
    ]
    r = _run(tmp_path, "DDoS-SYN_Flood", flows)
    assert [x["correction_rule"] for x in r] == [
        "ATACANTE", "ATACANTE", "PROPIO_ATACANTE", "PROPIO_ATACANTE", "PROPIO_ATACANTE", "ATACANTE", "FONDO"]
    assert [x["fila"] for x in r] == list(range(len(flows)))
    assert r[0]["label_corrected"] == "Malicious" and r[0]["detailed_corrected"] == "DDoS-SYN_Flood"
    assert r[0]["attacker_mac"] == ATT and r[1]["attacker_mac"] == ATT
    for x in r[2:5] + [r[6]]:
        assert x["label_corrected"] is None and x["detailed_corrected"] is None
    assert all(x["label_orig"] == "Malicious" and x["detailed_orig"] == "DDoS-SYN_Flood" for x in r)


def test_reglas_dns_spoofing(tmp_path):
    flows = [
        (DEV1, "192.168.137.50", 5353, ATT, GWIP, 53, 17),           # consulta desviada: ataque
        (ATT, GWIP, 53, DEV1, "192.168.137.50", 5354, 17),           # respuesta con la IP del gateway: ataque
        (ATT, ME, 5000, GW, GWIP, 53, 17),                           # DNS propio del atacante
        (DEV1, "192.168.137.50", 6000, ATT, "1.2.3.4", 443, 6),      # tráfico normal desviado
        (ATT, ME, 6001, DEV2, "192.168.137.60", 80, 6),              # otro tráfico del atacante
        (DEV1, "192.168.137.50", 6002, GW, GWIP, 53, 17),            # DNS normal sin desviar: fondo
    ]
    r = _run(tmp_path, "DNS_Spoofing", flows)
    assert [x["correction_rule"] for x in r] == [
        "DNS_SPOOF", "DNS_SPOOF", "PROPIO_ATACANTE", "DESVIADO_ARP", "ATACANTE_NO_DNS", "FONDO"]
    assert [x["detailed_corrected"] for x in r[:2]] == ["DNS_Spoofing", "DNS_Spoofing"]
    assert all(x["label_corrected"] is None for x in r[2:])


def test_benigno_y_mitm(tmp_path):
    flows = [(ATT, ME, 5000, DEV1, "192.168.137.50", 80, 6), (DEV1, "192.168.137.50", 1, DEV2, "192.168.137.60", 2, 6)]
    r = _run(tmp_path, "Benign_Final", flows)
    assert {x["correction_rule"] for x in r} == {"BENIGNO"}
    assert {(x["label_corrected"], x["detailed_corrected"]) for x in r} == {("Benign", "Benign")}
    r = _run(tmp_path, "MITM-ArpSpoofing", flows)
    assert [x["correction_rule"] for x in r] == ["ATACANTE", "FONDO"]
    assert r[0]["detailed_corrected"] == "MITM-ArpSpoofing"


def test_parametros_estables():
    a, b = L.params(), L.params()
    assert a == b and len(a["attackers"]) == 7 and a["rules_version"] == L.RULES_VERSION

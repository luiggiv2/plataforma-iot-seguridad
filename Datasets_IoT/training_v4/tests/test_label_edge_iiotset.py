"""Reglas del etiquetado por atacante de Edge-IIoTset sobre flujos sintéticos."""
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from training_v4 import label_edge_iiotset as L
from training_v4 import taxonomy

HOST, PI, GW = L.HOST_MAC, "dc:a6:32:fb:69:b5", "48:f9:7c:f6:cb:a1"
KALI, VICT, CLI = L.KALI_IP, "192.168.0.128", "192.168.0.101"


def _run(tmp_path, carpeta, stem, flows):
    cols = {k: [] for k in ("Capture ID", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
                            "Flow Start Us", "Flow End Us", "Src MAC", "Dst MAC")}
    for i, (smac, sip, sport, dmac, dip, dport, proto) in enumerate(flows):
        for k, v in zip(cols, ("cap", f"f{i}", sip, sport, dip, dport, proto, i, i + 1, smac, dmac)):
            cols[k].append(v)
    path = tmp_path / f"{carpeta}_{len(flows)}.parquet"
    pq.write_table(pa.table(cols), path)
    rel = duckdb.sql(L.label_sql(str(path), carpeta, stem))
    names = [d[0] for d in rel.description]
    return [dict(zip(names, r)) for r in rel.fetchall()]


def test_reglas_ataque_desde_la_kali(tmp_path):
    flows = [
        (HOST, KALI, 40000, PI, VICT, 80, 6),                      # ataque
        (PI, VICT, 47924, HOST, KALI, 4321, 6),                    # la víctima conecta a la Kali
        (HOST, KALI, 5000, GW, "192.168.0.1", 53, 17),             # DNS propio de la Kali
        (HOST, KALI, 5001, GW, "8.8.8.8", 443, 6),                 # salida propia a Internet
        (HOST, CLI, 6000, PI, VICT, 1883, 6),                      # cliente legítimo, misma MAC: fondo
        (PI, VICT, 7000, GW, "142.250.200.205", 443, 6),           # HTTPS de la víctima (IP de la tabla V): fondo
    ]
    r = _run(tmp_path, "attack", "SQL injection attack", flows)
    assert [x["correction_rule"] for x in r] == [
        "ATACANTE", "ATACANTE", "PROPIO_ATACANTE", "PROPIO_ATACANTE", "FONDO", "FONDO"]
    assert [x["fila"] for x in r] == list(range(len(flows)))
    assert r[0]["label_corrected"] == "Malicious" and r[0]["detailed_corrected"] == "SqlInjection"
    assert all(x["label_corrected"] is None and x["detailed_corrected"] is None for x in r[2:])
    assert all(x["detailed_orig"] == "SQL injection attack" for x in r)


def test_inundacion_con_origen_falsificado(tmp_path):
    flows = [
        (HOST, "207.192.25.133", 1111, PI, VICT, 0, 17),           # UDP con IP falsa: ataque
        (HOST, "16.226.184.201", 2222, PI, VICT, 0, 17),           # otra IP falsa: ataque
        (PI, VICT, 0, GW, "207.192.25.133", 0, 1),                 # ICMP de respuesta a la IP falsa
        (PI, VICT, 0, GW, "99.99.5.218", 0, 1),                    # respuesta sin paquete de origen: fondo
        (HOST, CLI, 6000, PI, VICT, 1883, 6),                      # cliente legítimo: fondo
    ]
    r = _run(tmp_path, "attack", "DDoS UDP Flood Attacks", flows)
    assert [x["correction_rule"] for x in r] == [
        "ATACANTE", "ATACANTE", "RESPUESTA_A_FALSIFICADA", "FONDO", "FONDO"]
    assert r[0]["detailed_corrected"] == "DDoS-UDP_Flood"


def test_normal_y_mitm(tmp_path):
    flows = [(HOST, "192.168.1.101", 5000, PI, "192.168.1.128", 1883, 6),   # sensor por MQTT: benigno
             (HOST, KALI, 5001, PI, VICT, 80, 6),                           # la Kali en una normal
             (HOST, "5.6.7.8", 5002, PI, VICT, 80, 6)]                      # IP falsificada en una normal
    r = _run(tmp_path, "normal", "Distance", flows)
    assert [x["correction_rule"] for x in r] == ["BENIGNO", "KALI_EN_NORMAL", "KALI_EN_NORMAL"]
    assert (r[0]["label_corrected"], r[0]["detailed_corrected"]) == ("Benign", "Benign")
    assert r[1]["label_corrected"] is None
    r = _run(tmp_path, "attack", L.MITM_STEM, flows)
    assert {x["correction_rule"] for x in r} == {"NO_OBSERVABLE"}
    assert all(x["label_corrected"] is None for x in r)


def test_mapa_cerrado_y_parametros_estables():
    for stem, lab in L.EDGE_TO_TAXONOMY.items():
        taxonomy.map_detailed_label(lab)          # falla si la etiqueta no existe
    assert taxonomy.map_detailed_label(L.EDGE_TO_TAXONOMY[L.MITM_STEM])[0] == taxonomy.NOT_OBSERVABLE
    assert L.params() == L.params() and L.params()["rules_version"] == L.RULES_VERSION

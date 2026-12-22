"""Reglas del etiquetado por atacante de GothAM sobre flujos sintéticos."""
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from training_v4 import label_gotham as L
from training_v4 import taxonomy

C1, C2, GW = "02:42:00:00:00:01", "02:42:00:00:00:02", "02:42:00:00:00:fe"


def _run(tmp_path, stem, flows):
    cols = {k: [] for k in ("Capture ID", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
                            "Flow Start Us", "Flow End Us", "Src MAC", "Dst MAC")}
    for i, (smac, sip, sport, dmac, dip, dport, proto) in enumerate(flows):
        for k, v in zip(cols, ("cap", f"f{i}", sip, sport, dip, dport, proto, i, i + 1, smac, dmac)):
            cols[k].append(v)
    path = tmp_path / f"{len(flows)}.parquet"
    pq.write_table(pa.table(cols), path)
    rel = duckdb.sql(L.label_sql(str(path), stem))
    names = [d[0] for d in rel.description]
    return [dict(zip(names, r)) for r in rel.fetchall()]


def test_captura_de_ataque(tmp_path):
    flows = [(C1, "192.168.3.10", 40000, C2, "192.168.3.50", 1883, 6),      # fuerza bruta MQTT
             (C2, "192.168.3.50", 1883, C1, "192.168.3.10", 40001, 6),      # el broker responde en otro flujo
             (C1, "192.168.3.10", 5000, GW, "192.168.3.1", 53, 17),         # DNS propio del atacante
             (C1, "192.168.3.61", 5001, C2, "192.168.3.50", 1883, 6)]       # sensor: fondo
    r = _run(tmp_path, "Metasploit prueba", flows)
    assert [x["correction_rule"] for x in r] == ["ATACANTE", "ATACANTE", "PROPIO_ATACANTE", "FONDO"]
    assert r[0]["detailed_corrected"] == "DictionaryBruteForce" and r[3]["label_corrected"] is None


def test_captura_benigna_excluye_atacante_y_origen_publico(tmp_path):
    flows = [(C1, "192.168.3.61", 5001, C2, "192.168.3.50", 1883, 6),      # sensor
             (C1, "192.168.3.10", 5002, C2, "192.168.3.50", 1883, 6),      # atacante conocido
             (C1, "7.176.188.181", 5003, C2, "192.168.3.50", 1883, 6),     # IP falsificada
             (C2, "192.168.3.50", 5004, GW, "8.8.8.8", 53, 17)]            # salida a Internet: benigna
    r = _run(tmp_path, "benigno_nuevo", flows)
    assert [x["correction_rule"] for x in r] == ["BENIGNO", "ATACANTE_EN_BENIGNO", "ORIGEN_PUBLICO", "BENIGNO"]
    assert r[0]["label_corrected"] == "Benign" and r[1]["label_corrected"] is None


def test_mitm_y_mapa():
    for stem, (_, _, clase) in L.CAPTURAS.items():
        taxonomy.map_detailed_label(clase)
    assert taxonomy.map_detailed_label(L.CAPTURAS["mitm1h"][2])[0] == taxonomy.NOT_OBSERVABLE
    assert "192.168.3.10" in L.ATACANTES_CONOCIDOS


def test_mitm_no_observable(tmp_path):
    r = _run(tmp_path, "mitm1h", [(C1, "192.168.3.20", 1, C2, "192.168.3.50", 1883, 6)])
    assert r[0]["correction_rule"] == "NO_OBSERVABLE" and r[0]["label_corrected"] is None


def test_inundacion_udp_a_puerto_de_servicio_es_ataque(tmp_path):
    flows = [(C1, "192.168.10.50", 1111, C2, "192.168.10.30", 53, 17),     # inundación al 53 de la víctima
             (C1, "192.168.10.50", 1112, GW, "192.168.10.1", 53, 17)]      # DNS propio al router
    r = _run(tmp_path, "mirai_nueva_prueba", flows)
    assert [x["correction_rule"] for x in r] == ["ATACANTE", "PROPIO_ATACANTE"]

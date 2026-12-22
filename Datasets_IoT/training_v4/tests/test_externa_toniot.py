"""CIC-ToN-IoT: exclusiones, mapa de clases y conversión con `cache.build_select` (CSV sintético)."""
import duckdb
import pandas as pd
import pytest

from training_v4 import cache, schema, taxonomy
from training_v4 import externa_toniot as T
from training_v4.tests.conftest import simulate_flows

KALI, VICT, LAN = "192.168.1.35", "192.168.1.190", "192.168.1.195"


def _csv(tmp_path):
    df, _ = simulate_flows(8, 7, schema.EXTRACTOR_JAVA, "Benign", "Benign", "2019-04-27 14:00:00")
    plan = [  # (Src IP, Dst IP, Protocol, Label, Attack, regla esperada)
        (KALI, VICT, 6, "1", "xss", None),
        (VICT, KALI, 6, "0", "Benign", "BENIGNO_CON_KALI"),       # respuesta del servidor atacado
        (LAN, "192.168.1.1", 6, "0", "Benign", None),            # benigno limpio
        ("8.6.0.1", "8.0.6.4", 0, "0", "Benign", "ARP_MAL_LEIDO"),
        (KALI, VICT, 6, "1", "ransomware", None),
        ("192.168.1.31", "192.168.1.1", 6, "1", "mitm", None),
        (LAN, "192.168.1.30", 17, "0", "Benign", "BENIGNO_CON_KALI"),
        ("192.168.1.3", LAN, 17, "0", "Benign", None),           # .3 no es Kali (.30-.39)
    ]
    for i, (s, d, p, lab, att, _) in enumerate(plan):
        df.loc[i, ["Src IP", "Dst IP", "Protocol", "Label"]] = [s, d, p, lab]
        df.loc[i, "Detailed_Label"] = att
    ts = pd.to_datetime(df["Timestamp"])
    df["Timestamp"] = ts.dt.strftime("%d/%m/%Y %I:%M:%S ") + ts.dt.strftime("%p").str.lower()
    df = df.rename(columns={"Detailed_Label": "Attack"})
    path = tmp_path / "CIC-ToN-IoT.csv"
    df.to_csv(path, index=False)
    return str(path), [x[5] for x in plan], [x[4] for x in plan]


def test_reglas_de_exclusion(tmp_path):
    path, esperadas, _ = _csv(tmp_path)
    got = [r[0] for r in duckdb.sql(f"SELECT {T.rule_sql()} FROM {T._raw(path)}").fetchall()]
    assert got == esperadas


@pytest.mark.parametrize("variant,quedan", [("corregidas", {0, 2, 4, 5, 7}), ("publicadas", {0, 1, 2, 4, 5, 6, 7})])
def test_variantes_y_conversion(tmp_path, variant, quedan):
    path, _, attacks = _csv(tmp_path)
    con = duckdb.connect()
    cache.register_taxonomy(con)
    rel = T.relation_sql(path, variant)
    header = cache.csv_header(con, path, relation=rel)
    assert "Detailed_Label" in header and "Attack" in header
    sql = cache.build_select(header, T.SOURCE, T.STEM, path, schema.get_contract(T.CONTRACT),
                             ["2019-04-27 00:00:00"], relation=rel)
    rows = con.execute(f"SELECT detailed_raw, l1, l2_family, ts FROM ({sql})").fetchall()
    assert sorted(r[0] for r in rows) == sorted(T.TON_TO_TAXONOMY[attacks[i]] for i in quedan)
    fam = {r[0]: (r[1], r[2]) for r in rows}
    assert fam["XSS"] == (1, "Exploit_Injection")
    assert fam["Backdoor_Malware"] == (1, "Malware_C2")
    assert fam["MITM-ArpSpoofing"][1] == taxonomy.NOT_OBSERVABLE
    assert all(r[3] is not None for r in rows)          # hora con "pm" en minúsculas


def test_hora_de_la_tarde_se_lee_en_24_h():
    sql = cache.grouping.sql_timestamp("'25/04/2019 05:18:52 pm'")
    assert str(duckdb.sql(f"SELECT {sql}").fetchone()[0]) == "2019-04-25 17:18:52"


def test_mapa_cerrado():
    for att, lab in T.TON_TO_TAXONOMY.items():
        taxonomy.map_detailed_label(lab)
    assert taxonomy.map_detailed_label(T.TON_TO_TAXONOMY["ransomware"])[0] == "Malware_C2"
    assert taxonomy.map_detailed_label(T.TON_TO_TAXONOMY["mitm"])[0] == taxonomy.NOT_OBSERVABLE

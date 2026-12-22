"""Contratos de columnas del extractor v4 (fuente de verdad).

- ``cicflow_base_v3``: contrato nuevo. Longitud canonica = payload de transporte.
  3.0.0 (2026-11-15) version inicial. 3.1.0 (2026-11-29): ``split_on_new_syn`` pasa a
  desactivado por defecto; mismas columnas.
- ``cicflow_base_v2_legacy``: las 84 columnas de ``pcap_to_cicflowmeter2.py``.

Cada columna declara tipo, rol, unidad, semantica de longitud, definicion y
casos borde. La documentacion en Markdown se genera a partir de este modulo
(``python -m extractor_v4 contract --markdown``).
"""
from __future__ import annotations

from dataclasses import dataclass

CONTRACT_V3 = "cicflow_base_v3"
CONTRACT_V3_VERSION = "3.1.0"
CONTRACT_LEGACY = "cicflow_base_v2_legacy"
MODE_V3 = "cicflow_base_v3"
MODE_LEGACY = "legacy_v2"

# Valores por defecto que forman parte del contrato (cambiar uno de ellos
# produce datos que NO son cicflow_base_v3 estandar; queda en el JSON lateral).
DEFAULTS = {
    "idle_timeout_s": 120.0,
    "active_timeout_s": 1800.0,
    "tcp_close": True,
    "tcp_close_linger_s": 1.0,
    # 3.1.0: desactivado. En floods que reutilizan la 5-tupla (CICIoT2023 DDoS-SYN_Flood) partia
    # cada SYN en un flujo de un paquete (25,7 M flujos frente a 2,37 M sin la regla).
    "split_on_new_syn": False,
    "activity_timeout_s": 5.0,
    "ddof": 1,
    "bulk_min_packets": 4,
    "bulk_max_gap_s": 1.0,
    "subflow_gap_s": 1.0,
    "zero_duration_rates": "zero",
    "max_active_flows": 1_000_000,
}


@dataclass(frozen=True)
class Col:
    name: str
    dtype: str      # "int" | "float" | "str"
    role: str       # id | base | indicator | aux | meta | target
    unit: str
    sem: str        # payload | cabecera L4 | cabecera L3 | IP | trama | -
    definition: str
    edge: str = ""


def _len4(prefix: str, who: str) -> list[Col]:
    e1 = "Sin paquetes en ese sentido: 0."
    return [
        Col(f"{prefix} Pkt Len Max", "float", "base", "bytes", "payload", f"Maximo del payload de transporte por paquete, {who}.", e1),
        Col(f"{prefix} Pkt Len Min", "float", "base", "bytes", "payload", f"Minimo del payload de transporte por paquete, {who}. Un SYN o un ACK puro valen 0.", e1),
        Col(f"{prefix} Pkt Len Mean", "float", "base", "bytes", "payload", f"Media del payload por paquete, {who}.", e1),
        Col(f"{prefix} Pkt Len Std", "float", "base", "bytes", "payload", f"Desviacion estandar del payload por paquete, {who} (ddof del contrato).", "n <= ddof: 0."),
    ]


def _iat5(prefix: str, who: str) -> list[Col]:
    e = "Menos de 2 paquetes en ese sentido: 0."
    return [
        Col(f"{prefix} IAT Tot", "float", "base", "us", "-", f"Suma de los tiempos entre llegadas {who} (ultimo menos primero si la captura es monotona).", e),
        Col(f"{prefix} IAT Mean", "float", "base", "us", "-", f"Media de los tiempos entre llegadas {who}.", e),
        Col(f"{prefix} IAT Std", "float", "base", "us", "-", f"Desviacion estandar de los tiempos entre llegadas {who}.", "Menos de ddof+1 intervalos: 0."),
        Col(f"{prefix} IAT Max", "float", "base", "us", "-", f"Maximo tiempo entre llegadas {who}.", e),
        Col(f"{prefix} IAT Min", "float", "base", "us", "-", f"Minimo tiempo entre llegadas {who}.", e),
    ]


_RATE_EDGE = "Duracion 0 (incluye flujos de un paquete): 0 e is_zero_duration = 1 (NaN si zero_duration_rates = 'nan')."
_NA_TCP = "Sin TCP: 0."

V3_COLUMNS: list[Col] = [
    # ---- identificadores ----
    Col("Flow ID", "str", "id", "-", "-", "`SrcIP-DstIP-SrcPort-DstPort-Protocol`, con el origen del primer paquete visto."),
    Col("Src IP", "str", "id", "-", "-", "IP de origen del primer paquete del flujo (define el sentido forward).", "IPv6 en forma comprimida."),
    Col("Src Port", "int", "id", "-", "-", "Puerto de origen TCP/UDP/SCTP.", "ICMP, ICMPv6 y otros protocolos: 0. Fragmento sin primer fragmento visto: 0."),
    Col("Dst IP", "str", "id", "-", "-", "IP de destino del primer paquete."),
    Col("Dst Port", "int", "id", "-", "-", "Puerto de destino.", "Igual que Src Port."),
    Col("Protocol", "int", "base", "IANA", "-", "Numero de protocolo IP (6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6).", "IPv6: protocolo de la capa superior tras las cabeceras de extension."),
    Col("Timestamp", "str", "id", "UTC", "-", "Instante del primer paquete, ISO 8601 UTC con microsegundos (`2026-03-06T12:00:00.123456Z`)."),
    # ---- base (mismos nombres que cicflow_base_v2) ----
    Col("Flow Duration", "float", "base", "us", "-", "Ultima marca de tiempo menos la primera (max - min).", "Un paquete: 0."),
    Col("Tot Fwd Pkts", "int", "base", "paquetes", "-", "Paquetes en sentido forward (origen -> destino).", "Siempre >= 1."),
    Col("Tot Bwd Pkts", "int", "base", "paquetes", "-", "Paquetes en sentido backward."),
    Col("TotLen Fwd Pkts", "float", "base", "bytes", "payload", "Suma del payload de transporte forward."),
    Col("TotLen Bwd Pkts", "float", "base", "bytes", "payload", "Suma del payload de transporte backward."),
    *_len4("Fwd", "sentido forward"),
    *_len4("Bwd", "sentido backward"),
    Col("Flow Byts/s", "float", "base", "bytes/s", "payload", "(TotLen Fwd + TotLen Bwd) / duracion en segundos.", _RATE_EDGE),
    Col("Flow Pkts/s", "float", "base", "paquetes/s", "-", "Paquetes totales / duracion.", _RATE_EDGE),
    Col("Flow IAT Mean", "float", "base", "us", "-", "Media de los tiempos entre paquetes consecutivos del flujo (orden de llegada).", "Un paquete: 0."),
    Col("Flow IAT Std", "float", "base", "us", "-", "Desviacion estandar de los tiempos entre paquetes.", "Menos de ddof+1 intervalos: 0."),
    Col("Flow IAT Max", "float", "base", "us", "-", "Maximo tiempo entre paquetes.", "Un paquete: 0."),
    Col("Flow IAT Min", "float", "base", "us", "-", "Minimo tiempo entre paquetes.", "Un paquete: 0. Marcas de tiempo no monotonas: el intervalo negativo cuenta como 0."),
    *_iat5("Fwd", "forward"),
    *_iat5("Bwd", "backward"),
    Col("Fwd PSH Flags", "int", "base", "paquetes", "-", "Paquetes forward con PSH.", _NA_TCP),
    Col("Bwd PSH Flags", "int", "base", "paquetes", "-", "Paquetes backward con PSH.", _NA_TCP),
    Col("Fwd URG Flags", "int", "base", "paquetes", "-", "Paquetes forward con URG.", _NA_TCP),
    Col("Bwd URG Flags", "int", "base", "paquetes", "-", "Paquetes backward con URG.", _NA_TCP),
    Col("Fwd Header Len", "int", "base", "bytes", "cabecera L4", "Suma de las cabeceras de transporte forward (TCP con opciones; UDP 8; ICMP/ICMPv6 8; SCTP 12; otros 0). No incluye IP.", "Fragmento no inicial: 0 para ese paquete."),
    Col("Bwd Header Len", "int", "base", "bytes", "cabecera L4", "Igual, backward."),
    Col("Fwd Pkts/s", "float", "base", "paquetes/s", "-", "Tot Fwd Pkts / duracion.", _RATE_EDGE),
    Col("Bwd Pkts/s", "float", "base", "paquetes/s", "-", "Tot Bwd Pkts / duracion.", _RATE_EDGE),
    Col("Pkt Len Min", "float", "base", "bytes", "payload", "Minimo del payload por paquete, ambos sentidos."),
    Col("Pkt Len Max", "float", "base", "bytes", "payload", "Maximo del payload por paquete, ambos sentidos."),
    Col("Pkt Len Mean", "float", "base", "bytes", "payload", "Media del payload por paquete, ambos sentidos."),
    Col("Pkt Len Std", "float", "base", "bytes", "payload", "Desviacion estandar del payload, ambos sentidos.", "n <= ddof: 0."),
    Col("Pkt Len Var", "float", "base", "bytes^2", "payload", "Varianza del payload, ambos sentidos (mismo ddof).", "n <= ddof: 0."),
    Col("FIN Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con FIN (ambos sentidos).", _NA_TCP),
    Col("SYN Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con SYN.", _NA_TCP),
    Col("RST Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con RST.", _NA_TCP),
    Col("PSH Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con PSH.", _NA_TCP),
    Col("ACK Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con ACK.", _NA_TCP),
    Col("URG Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con URG.", _NA_TCP),
    Col("CWE Flag Count", "int", "base", "paquetes", "-", "Paquetes con CWR (el nombre `CWE` es heredado).", _NA_TCP),
    Col("ECE Flag Cnt", "int", "base", "paquetes", "-", "Paquetes con ECE.", _NA_TCP),
    Col("Down/Up Ratio", "float", "base", "razon", "-", "Tot Bwd Pkts / Tot Fwd Pkts (division real)."),
    Col("Pkt Size Avg", "float", "base", "bytes", "payload", "Payload total / paquetes totales. Redundante con Pkt Len Mean; se conserva por compatibilidad de nombres."),
    Col("Fwd Seg Size Avg", "float", "base", "bytes", "payload", "TotLen Fwd Pkts / Tot Fwd Pkts. Redundante con Fwd Pkt Len Mean."),
    Col("Bwd Seg Size Avg", "float", "base", "bytes", "payload", "TotLen Bwd Pkts / Tot Bwd Pkts.", "Sin backward: 0."),
    Col("Fwd Byts/b Avg", "float", "base", "bytes", "payload", "Bytes de payload en rafagas (bulk) forward / numero de rafagas. Rafaga (CICFlowMeter): >= 4 paquetes con payload seguidos en un sentido, separados <= 1 s y sin paquete con payload del otro sentido entre medias.", "Sin rafagas: 0."),
    Col("Fwd Pkts/b Avg", "float", "base", "paquetes", "-", "Paquetes en rafagas forward / numero de rafagas.", "Sin rafagas: 0."),
    Col("Fwd Blk Rate Avg", "float", "base", "bytes/s", "payload", "Bytes en rafagas forward / duracion acumulada de las rafagas.", "Sin rafagas o duracion 0: 0."),
    Col("Bwd Byts/b Avg", "float", "base", "bytes", "payload", "Igual que Fwd Byts/b Avg, backward.", "Sin rafagas: 0."),
    Col("Bwd Pkts/b Avg", "float", "base", "paquetes", "-", "Igual que Fwd Pkts/b Avg, backward.", "Sin rafagas: 0."),
    Col("Bwd Blk Rate Avg", "float", "base", "bytes/s", "payload", "Igual que Fwd Blk Rate Avg, backward.", "Sin rafagas o duracion 0: 0."),
    Col("Subflow Fwd Pkts", "float", "base", "paquetes", "-", "Tot Fwd Pkts / Subflow Count (division real).", "Un solo subflujo: igual al total."),
    Col("Subflow Fwd Byts", "float", "base", "bytes", "payload", "TotLen Fwd Pkts / Subflow Count."),
    Col("Subflow Bwd Pkts", "float", "base", "paquetes", "-", "Tot Bwd Pkts / Subflow Count."),
    Col("Subflow Bwd Byts", "float", "base", "bytes", "payload", "TotLen Bwd Pkts / Subflow Count."),
    Col("Init Fwd Win Byts", "int", "base", "bytes", "-", "Ventana TCP anunciada (sin escalar) en el primer paquete forward.", "Sin TCP: -1."),
    Col("Init Bwd Win Byts", "int", "base", "bytes", "-", "Ventana TCP anunciada en el primer paquete backward.", "Sin TCP o sin paquetes backward: -1."),
    Col("Fwd Act Data Pkts", "int", "base", "paquetes", "payload", "Paquetes forward con payload >= 1 byte."),
    Col("Fwd Seg Size Min", "int", "base", "bytes", "cabecera L4", "Minimo de la cabecera de transporte entre los paquetes forward (definicion de CICFlowMeter: `min_seg_size_forward`). TCP 20-60, UDP 8, ICMP 8.", "Protocolos sin cabecera reconocida o solo fragmentos no iniciales: 0."),
    Col("Active Mean", "float", "base", "us", "-", "Media de los periodos activos: tramos sin pausas >= activity_timeout (5 s). Solo cuentan los de duracion > 0.", "Sin periodos: 0."),
    Col("Active Std", "float", "base", "us", "-", "Desviacion estandar de los periodos activos.", "n <= ddof: 0."),
    Col("Active Max", "float", "base", "us", "-", "Periodo activo mas largo.", "Sin periodos: 0."),
    Col("Active Min", "float", "base", "us", "-", "Periodo activo mas corto.", "Sin periodos: 0."),
    Col("Idle Mean", "float", "base", "us", "-", "Media de las pausas >= activity_timeout entre paquetes.", "Sin pausas: 0."),
    Col("Idle Std", "float", "base", "us", "-", "Desviacion estandar de las pausas.", "n <= ddof: 0."),
    Col("Idle Max", "float", "base", "us", "-", "Pausa mas larga.", "Sin pausas: 0."),
    Col("Idle Min", "float", "base", "us", "-", "Pausa mas corta.", "Sin pausas: 0."),
    # ---- indicadores ----
    Col("is_single_packet", "int", "indicator", "0/1", "-", "1 si el flujo tiene exactamente un paquete."),
    Col("is_zero_duration", "int", "indicator", "0/1", "-", "1 si Flow Duration = 0 (un paquete, o varios con la misma marca de tiempo). Las cuatro tasas valen 0 en ese caso."),
    # ---- auxiliares: permiten reconstruir la semantica legada ----
    Col("Fwd L3 Hdr Len", "int", "aux", "bytes", "cabecera L3", "Suma de las cabeceras IP forward (IPv4 con opciones; IPv6 40 + extensiones)."),
    Col("Bwd L3 Hdr Len", "int", "aux", "bytes", "cabecera L3", "Igual, backward."),
    Col("Fwd IP Byts", "int", "aux", "bytes", "IP", "Suma de la longitud total del datagrama IP forward (cabecera IP + L4 + payload), tomada del campo de longitud de IP.", "Longitud IP 0 (TSO): se usa lo capturado."),
    Col("Bwd IP Byts", "int", "aux", "bytes", "IP", "Igual, backward."),
    Col("Fwd Frame Byts", "int", "aux", "bytes", "trama", "Suma de los bytes capturados por trama forward (`len(buf)`, la longitud que usa legacy_v2). Depende de la capa de enlace."),
    Col("Bwd Frame Byts", "int", "aux", "bytes", "trama", "Igual, backward."),
    Col("Link Hdr Len", "int", "aux", "bytes", "trama", "Bytes de cabecera de enlace del primer paquete (Ethernet 14, +4 por VLAN; SLL 16; SLL2 20; IP cruda 0)."),
    Col("Fwd IP Pkt Len Max", "float", "aux", "bytes", "IP", "Maximo de la longitud IP por paquete, forward."),
    Col("Fwd IP Pkt Len Min", "float", "aux", "bytes", "IP", "Minimo de la longitud IP por paquete, forward."),
    Col("Fwd IP Pkt Len Mean", "float", "aux", "bytes", "IP", "Media de la longitud IP por paquete, forward."),
    Col("Fwd IP Pkt Len Std", "float", "aux", "bytes", "IP", "Desviacion estandar de la longitud IP, forward.", "n <= ddof: 0."),
    Col("Bwd IP Pkt Len Max", "float", "aux", "bytes", "IP", "Igual, backward.", "Sin backward: 0."),
    Col("Bwd IP Pkt Len Min", "float", "aux", "bytes", "IP", "Igual, backward.", "Sin backward: 0."),
    Col("Bwd IP Pkt Len Mean", "float", "aux", "bytes", "IP", "Igual, backward.", "Sin backward: 0."),
    Col("Bwd IP Pkt Len Std", "float", "aux", "bytes", "IP", "Igual, backward.", "n <= ddof: 0."),
    Col("Subflow Count", "int", "aux", "subflujos", "-", "1 + numero de pausas > subflow_gap (1 s) entre paquetes consecutivos del flujo."),
    Col("Fwd Bulk Count", "int", "aux", "rafagas", "-", "Numero de rafagas forward."),
    Col("Bwd Bulk Count", "int", "aux", "rafagas", "-", "Numero de rafagas backward."),
    Col("Frag Pkts", "int", "aux", "paquetes", "-", "Paquetes del flujo que son fragmentos IP (inicial o no)."),
    # ---- metadatos (nunca son caracteristicas del modelo) ----
    Col("IP Version", "int", "meta", "-", "-", "4 o 6."),
    Col("Src MAC", "str", "meta", "-", "-", "MAC de origen del primer paquete.", "Sin capa de enlace con MAC (IP cruda, loopback): vacio. SLL: direccion del emisor de cada paquete; se toma la del primero."),
    Col("Dst MAC", "str", "meta", "-", "-", "MAC de destino del primer paquete.", "SLL/SLL2 no la traen: se toma la MAC de origen del primer paquete backward; si no hay, vacio."),
    Col("Flow Start Us", "int", "meta", "us", "-", "Marca de tiempo del primer paquete, microsegundos Unix."),
    Col("Flow End Us", "int", "meta", "us", "-", "Marca de tiempo mayor del flujo, microsegundos Unix."),
    Col("Close Reason", "str", "meta", "-", "-", "Por que se cerro el flujo: `idle`, `active`, `fin`, `rst`, `syn_reuse`, `eof`, `evicted`, `cut`."),
    Col("Capture ID", "str", "meta", "-", "-", "Identificador de la captura (por defecto el nombre del archivo sin extension)."),
    Col("extractor_version", "str", "meta", "-", "-", "Version de extractor_v4."),
    Col("contract_version", "str", "meta", "-", "-", "`cicflow_base_v3@3.1.0`."),
    # ---- objetivos ----
    Col("Label", "str", "target", "-", "-", "Etiqueta de primer nivel asignada por el etiquetador.", "Sin etiquetador: vacio."),
    Col("Detailed_Label", "str", "target", "-", "-", "Etiqueta detallada.", "Sin etiquetador: vacio."),
]

V3_NAMES = [c.name for c in V3_COLUMNS]
V3_DTYPES = {c.name: c.dtype for c in V3_COLUMNS}
V3_BASE_FEATURES = [c.name for c in V3_COLUMNS if c.role == "base"]          # 77
V3_INDICATORS = [c.name for c in V3_COLUMNS if c.role == "indicator"]
V3_AUX = [c.name for c in V3_COLUMNS if c.role == "aux"]
V3_META = [c.name for c in V3_COLUMNS if c.role in ("id", "meta")]
V3_TARGETS = [c.name for c in V3_COLUMNS if c.role == "target"]
V3_RATE_COLUMNS = ["Flow Byts/s", "Flow Pkts/s", "Fwd Pkts/s", "Bwd Pkts/s"]

# Columnas del extractor legado, en su orden exacto (84).
LEGACY_COLUMNS = [
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts",
    "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean", "Fwd Pkt Len Std",
    "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean", "Bwd Pkt Len Std",
    "Flow Byts/s", "Flow Pkts/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Tot", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Len", "Bwd Header Len",
    "Fwd Pkts/s", "Bwd Pkts/s",
    "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std", "Pkt Len Var",
    "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt",
    "ACK Flag Cnt", "URG Flag Cnt", "CWE Flag Count", "ECE Flag Cnt",
    "Down/Up Ratio",
    "Pkt Size Avg", "Fwd Seg Size Avg", "Bwd Seg Size Avg",
    "Fwd Byts/b Avg", "Fwd Pkts/b Avg", "Fwd Blk Rate Avg",
    "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
    "Init Fwd Win Byts", "Init Bwd Win Byts",
    "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
    "Label",
]
_LEGACY_INT = {
    "Src Port", "Dst Port", "Protocol", "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Fwd PSH Flags", "Bwd PSH Flags",
    "Fwd URG Flags", "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len",
    "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt",
    "URG Flag Cnt", "CWE Flag Count", "ECE Flag Cnt",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
    "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Act Data Pkts", "Fwd Seg Size Min",
}
_LEGACY_STR = {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label", "Detailed_Label"}
LEGACY_DTYPES = {
    n: ("str" if n in _LEGACY_STR else "int" if n in _LEGACY_INT else "float")
    for n in LEGACY_COLUMNS + ["Detailed_Label"]
}


def columns_for(mode: str) -> list[str]:
    if mode == MODE_V3:
        return list(V3_NAMES)
    if mode == MODE_LEGACY:
        return list(LEGACY_COLUMNS) + ["Detailed_Label"]
    raise ValueError(f"modo desconocido: {mode}")


def dtypes_for(mode: str) -> dict[str, str]:
    return dict(V3_DTYPES) if mode == MODE_V3 else dict(LEGACY_DTYPES)


def contract_markdown() -> str:
    out = ["| # | Columna | Tipo | Rol | Unidad | Semantica | Definicion | Casos borde |",
           "|---:|---|---|---|---|---|---|---|"]
    for i, c in enumerate(V3_COLUMNS, 1):
        d = c.definition.replace("|", "\\|")
        e = c.edge.replace("|", "\\|")
        out.append(f"| {i} | `{c.name}` | {c.dtype} | {c.role} | {c.unit} | {c.sem} | {d} | {e} |")
    return "\n".join(out)


assert len(V3_BASE_FEATURES) == 77, len(V3_BASE_FEATURES)
assert len(set(V3_NAMES)) == len(V3_NAMES)
assert V3_NAMES[:83] == LEGACY_COLUMNS[:83]

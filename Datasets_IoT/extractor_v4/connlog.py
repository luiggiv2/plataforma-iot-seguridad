"""Lectura de ``conn.log.labeled`` (Zeek/Bro, IoT-23) y cruce flujo <-> conexion.

Formato. Archivo TSV de Zeek con cabeceras ``#...``. En IoT-23 las tres ultimas
columnas (``tunnel_parents``, ``label``, ``detailed-label``) van dentro del
ULTIMO campo tabulado, separadas por espacios, p. ej.
``(empty)   Malicious   PartOfAHorizontalPortScan``. Tambien se acepta la
variante con las tres columnas separadas por tabuladores.

ICMP. Zeek no tiene puertos en ICMP: guarda el TIPO en ``id.orig_p`` y el CODIGO
en ``id.resp_p``. Aqui se conservan ``orig_p``/``resp_p`` tal cual y se copian a
``icmp_type``/``icmp_code`` (nulos si no es ICMP). En el cruce, los puertos de
los flujos ICMP se ignoran en ambos lados (clave con puertos 0): el flujo se
cruza por par de IP, protocolo y tiempo. Zeek escribe ``icmp`` para ICMPv4 y
para ICMPv6; el numero IANA sale de la familia de la IP (1 o 58).

Este modulo no depende de ``training_v4`` ni de DuckDB. Quien escribe en disco
(``training_v4/relabel_iot23.py``) valida antes la ruta con la guarda.
"""
from __future__ import annotations

import gzip
import json
import os
import re
from bisect import bisect_left

PROTO_IANA = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58, "ipv6-icmp": 58}
ICMP_PROTOS = (1, 58)

# Orden estandar del conn.log de Zeek (se usa si el archivo no trae #fields).
ZEEK_CONN_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
    "label", "detailed-label"]

# Campos que se extraen, en este orden (nombre Zeek -> columna de salida).
_WANTED = [("ts", "ts"), ("uid", "uid"), ("id.orig_h", "orig_h"), ("id.orig_p", "orig_p"),
           ("id.resp_h", "resp_h"), ("id.resp_p", "resp_p"), ("proto", "proto"),
           ("service", "service"), ("duration", "duration"), ("orig_bytes", "orig_bytes"),
           ("resp_bytes", "resp_bytes"), ("conn_state", "conn_state"), ("history", "history"),
           ("orig_pkts", "orig_pkts"), ("resp_pkts", "resp_pkts"),
           ("label", "label"), ("detailed-label", "detailed_label")]
OUT_COLUMNS = [o for _, o in _WANTED] + ["icmp_type", "icmp_code"]
_NULLS = ("-", "(empty)", "")

# Estados de Zeek de un intento TCP sin conexion establecida (regla R1):
#   S0      SYN visto, sin respuesta.
#   REJ     SYN respondido con RST (rechazado).
#   RSTOS0  el origen envio SYN y luego RST, sin SYN-ACK del destino.
#   SH      el origen envio SYN y luego FIN, sin SYN-ACK (medio abierta).
# RSTR ("el destino envio RST") NO entra por defecto: Zeek lo usa para conexiones
# ESTABLECIDAS que el destino aborta, es decir, hubo respuesta. Se puede anadir
# con --r1-states.
SCAN_CONN_STATES = ("S0", "REJ", "RSTOS0", "SH")


def normalize_label(label) -> str:
    """Benign / Malicious con mayusculas uniformes; '-' si viene vacia. No inventa."""
    if label is None or str(label).strip() in ("-", ""):
        return "-"
    s = str(label).strip()
    ll = s.lower()
    if ll in ("benign", "normal", "legitimate", "background"):
        return "Benign"
    if "malicious" in ll:
        return "Malicious"
    return s


def proto_number(proto: str, orig_h: str) -> int | None:
    p = (proto or "").strip().lower()
    if p == "icmp":
        return 58 if ":" in (orig_h or "") else 1
    return PROTO_IANA.get(p)


def find_conn_logs(root) -> dict[str, dict]:
    """Busca ``conn.log.labeled`` (o ``.gz``) de forma recursiva.

    Devuelve ``{captura: {"path", "readme"}}``. La captura es el directorio que
    contiene a ``bro/`` (o el directorio del archivo si no cuelga de ``bro``)."""
    out: dict[str, dict] = {}
    for dirpath, _dirs, files in os.walk(str(root)):
        for fn in sorted(files):
            if not (fn == "conn.log.labeled" or fn == "conn.log.labeled.gz"):
                continue
            cap_dir = dirpath
            if os.path.basename(cap_dir).lower() in ("bro", "zeek"):
                cap_dir = os.path.dirname(cap_dir)
            name = os.path.basename(cap_dir.rstrip(os.sep))
            if name in out:
                raise ValueError(f"captura duplicada '{name}': {out[name]['path']} y {os.path.join(dirpath, fn)}")
            readme = None
            for d in (cap_dir, dirpath):
                for cand in sorted(os.listdir(d)):
                    if cand.lower().startswith("readme"):
                        readme = os.path.join(d, cand)
                        break
                if readme:
                    break
            out[name] = {"path": os.path.join(dirpath, fn), "readme": readme}
    return dict(sorted(out.items()))


def _open(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def _split(line: str, n_fields: int | None) -> list[str]:
    parts = line.split("\t")
    if n_fields is None or len(parts) < n_fields:
        # tunnel_parents, label y detailed-label juntos en el ultimo campo.
        tail = parts[-1].split()
        if len(tail) >= 2:
            parts = parts[:-1] + tail
    return [p.strip() for p in parts]


def iter_raw_rows(path, stats: dict | None = None):
    """Generador en streaming: una lista de cadenas por conexion, en el orden de
    ``_WANTED``. Las lineas con un numero de campos inesperado se cuentan en
    ``stats['bad_lines']`` y se descartan (nunca se rellenan)."""
    names = None
    idx = None
    st = stats if stats is not None else {}
    st.setdefault("bad_lines", 0)
    st.setdefault("lines", 0)
    with _open(path) as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line[0] == "#":
                if line.startswith("#fields"):
                    names = _split(line, None)[1:]
                    idx = None
                continue
            if names is None:
                names = list(ZEEK_CONN_FIELDS)
                st["no_header"] = True
            if idx is None:
                missing = [z for z, _ in _WANTED if z not in names]
                if missing:
                    raise ValueError(f"{path}: faltan campos en #fields: {missing}")
                idx = [names.index(z) for z, _ in _WANTED]
                st["fields"] = names
            parts = _split(line, len(names))
            st["lines"] += 1
            if len(parts) != len(names):
                st["bad_lines"] += 1
                continue
            yield [parts[i] for i in idx]


def parse_to_parquet(path, out_path, batch_rows: int = 500_000) -> dict:
    """``conn.log.labeled`` -> Parquet (streaming, por lotes). Escribe en
    ``out_path + '.tmp'`` y renombra al terminar. Devuelve estadisticas."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    schema = pa.schema([
        ("ts", pa.float64()), ("uid", pa.string()), ("orig_h", pa.string()), ("orig_p", pa.int32()),
        ("resp_h", pa.string()), ("resp_p", pa.int32()), ("proto", pa.int16()), ("service", pa.string()),
        ("duration", pa.float64()), ("orig_bytes", pa.int64()), ("resp_bytes", pa.int64()),
        ("conn_state", pa.string()), ("history", pa.string()), ("orig_pkts", pa.int64()),
        ("resp_pkts", pa.int64()), ("label", pa.string()), ("detailed_label", pa.string()),
        ("icmp_type", pa.int32()), ("icmp_code", pa.int32())])
    nulls = pa.array(list(_NULLS), pa.string())
    labels_norm: dict[str, str] = {}
    stats = {"rows": 0, "ts_min": None, "ts_max": None, "labels": {}, "protos": {},
             "unknown_proto_rows": 0, "bad_values": 0}

    def _num(col, typ):
        arr = pa.array(col, pa.string())
        arr = pc.if_else(pc.is_in(arr, value_set=nulls), pa.scalar(None, pa.string()), arr)
        try:
            return arr.cast(typ)
        except (pa.ArrowInvalid, pa.ArrowNotImplementedError):
            vals = []
            for v in col:
                try:
                    vals.append(None if v in _NULLS else (float(v) if typ == pa.float64() else int(float(v))))
                except ValueError:
                    vals.append(None)
                    stats["bad_values"] += 1
            return pa.array(vals, typ)

    def _txt(col, keep_dash=False):
        arr = pa.array(col, pa.string())
        if keep_dash:
            return arr
        return pc.if_else(pc.is_in(arr, value_set=nulls), pa.scalar(None, pa.string()), arr)

    def _flush(rows, writer):
        c = list(zip(*rows))
        ts, uid, oh, op, rh, rp, pr, svc, dur, ob, rb, cs, hist, opk, rpk, lab, det = c
        protos = [proto_number(p, h) for p, h in zip(pr, oh)]
        stats["unknown_proto_rows"] += sum(1 for p in protos if p is None)
        lab_n = []
        for v in lab:
            n = labels_norm.get(v)
            if n is None:
                n = labels_norm[v] = normalize_label(v)
            lab_n.append(n)
        det_n = [d if d not in ("", "(empty)") else "-" for d in det]
        for k in zip(lab_n, det_n):
            key = f"{k[0]}|{k[1]}"
            stats["labels"][key] = stats["labels"].get(key, 0) + 1
        for p in protos:
            stats["protos"][str(p)] = stats["protos"].get(str(p), 0) + 1
        op_a, rp_a = _num(op, pa.int32()), _num(rp, pa.int32())
        is_icmp = pc.is_in(pa.array(protos, pa.int16()), value_set=pa.array(ICMP_PROTOS, pa.int16()))
        null32 = pa.scalar(None, pa.int32())
        ts_a = _num(ts, pa.float64())
        tbl = pa.Table.from_arrays([
            ts_a, _txt(uid), pc.utf8_lower(_txt(oh)), op_a, pc.utf8_lower(_txt(rh)), rp_a,
            pa.array(protos, pa.int16()), _txt(svc), _num(dur, pa.float64()),
            _num(ob, pa.int64()), _num(rb, pa.int64()), _txt(cs), _txt(hist),
            _num(opk, pa.int64()), _num(rpk, pa.int64()),
            pa.array(lab_n, pa.string()), pa.array(det_n, pa.string()),
            pc.if_else(is_icmp, op_a, null32), pc.if_else(is_icmp, rp_a, null32)], schema=schema)
        writer.write_table(tbl)
        stats["rows"] += tbl.num_rows
        mm = pc.min_max(ts_a).as_py()
        if mm["min"] is not None:
            stats["ts_min"] = mm["min"] if stats["ts_min"] is None else min(stats["ts_min"], mm["min"])
            stats["ts_max"] = mm["max"] if stats["ts_max"] is None else max(stats["ts_max"], mm["max"])

    tmp = str(out_path) + ".tmp"
    raw_stats: dict = {}
    writer = pq.ParquetWriter(tmp, schema, compression="zstd")
    try:
        buf = []
        for row in iter_raw_rows(path, raw_stats):
            buf.append(row)
            if len(buf) >= batch_rows:
                _flush(buf, writer)
                buf = []
        if buf:
            _flush(buf, writer)
    finally:
        writer.close()
    os.replace(tmp, str(out_path))
    stats["bad_lines"] = raw_stats.get("bad_lines", 0)
    stats["lines"] = raw_stats.get("lines", 0)
    stats["no_header"] = bool(raw_stats.get("no_header", False))
    return stats


_PCAP_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-(\d{1,3}(?:\.\d{1,3}){3}))")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_PRIVATE_RE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")


def is_private(ip: str) -> bool:
    return bool(_PRIVATE_RE.match(ip or ""))


def ip_from_name(name: str) -> str | None:
    """IP privada incluida en el nombre del pcap/CSV (p. ej. ``...-192.168.1.196``)."""
    for ip in _IP_RE.findall(name or ""):
        if is_private(ip):
            return ip
    return None


def readme_info(readme_path) -> dict:
    """Extrae del README el nombre del pcap y la IP del host infectado, si constan."""
    info = {"pcap_names": [], "infected_ip": None, "infected_ip_evidence": None}
    if not readme_path or not os.path.exists(readme_path):
        return info
    with open(readme_path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read(200_000)
    info["pcap_names"] = sorted({m[0] for m in _PCAP_RE.findall(text)})
    for line in text.splitlines():
        if re.search(r"infected|malware\s+ip|device\s+ip", line, re.I):
            ips = [ip for ip in _IP_RE.findall(line) if is_private(ip)]
            if ips:
                info["infected_ip"], info["infected_ip_evidence"] = ips[0], line.strip()[:200]
                break
    if info["infected_ip"] is None:
        ips = {m[1] for m in _PCAP_RE.findall(text) if is_private(m[1])}
        if len(ips) == 1:
            info["infected_ip"] = ips.pop()
            info["infected_ip_evidence"] = "IP del nombre del pcap citado en el README"
    info["text_lower"] = text.lower()
    return info


# ── Cruce en memoria (para ConnLogLabeler; el reetiquetado masivo usa DuckDB) ──

def flow_key(src, sport, dst, dport, proto):
    """Clave canonica sin sentido (igual en ambos sentidos) y si se invirtio.
    En ICMP los puertos no cuentan (Zeek guarda ahi tipo y codigo)."""
    src, dst = str(src).lower(), str(dst).lower()
    if proto in ICMP_PROTOS:
        sport = dport = 0
    a, b = (src, int(sport)), (dst, int(dport))
    swapped = a > b
    if swapped:
        a, b = b, a
    return (a[0], a[1], b[0], b[1], int(proto)), swapped


def choose(cands: list[tuple]) -> tuple:
    """``cands``: (overlap_s, |dif. de inicio|, uid, label, detailed, extra).
    Gana el mayor solapamiento (desempate: inicio mas cercano, uid). Si entre
    los candidatos hay etiquetas distintas el resultado es ``conflict``."""
    best = min(cands, key=lambda c: (-c[0], c[1], c[2] or ""))
    status = "conflict" if len({(c[3], c[4]) for c in cands}) > 1 else "matched"
    return status, best


class ConnLogIndex:
    """Indice en memoria 5-tupla -> conexiones ordenadas por inicio. Solo para
    capturas pequenas o medianas: una captura de millones de conexiones debe
    cruzarse con ``training_v4/relabel_iot23.py`` (DuckDB, fuera de memoria)."""

    def __init__(self, max_rows: int = 5_000_000):
        self.max_rows = max_rows
        self.by_key: dict = {}
        self.rows = 0
        self.max_dur = 0.0

    @classmethod
    def from_path(cls, path, max_rows: int = 5_000_000) -> "ConnLogIndex":
        ix = cls(max_rows)
        for r in iter_raw_rows(path):
            ts, uid, oh, op, rh, rp, pr, _svc, dur, _ob, _rb, cs, hist, _opk, _rpk, lab, det = r
            proto = proto_number(pr, oh)
            if proto is None:
                continue
            try:
                t0 = float(ts)
                d = 0.0 if dur in _NULLS else float(dur)
                key, swapped = flow_key(oh, op, rh, rp, proto)
            except ValueError:
                continue
            ix.by_key.setdefault(key, []).append(
                (t0, t0 + d, uid, normalize_label(lab), det if det not in ("", "(empty)") else "-",
                 swapped, cs, hist))
            ix.max_dur = max(ix.max_dur, d)
            ix.rows += 1
            if ix.rows > max_rows:
                raise MemoryError(
                    f"{path}: mas de {max_rows:,} conexiones; usar training_v4/relabel_iot23.py (DuckDB)")
        for v in ix.by_key.values():
            v.sort()
        return ix

    def lookup(self, src, sport, dst, dport, proto, start_s, dur_s=0.0, tol=2.0):
        """Devuelve ``(status, match)``; ``match`` es None si ``unmatched``, o
        ``dict(label, detailed, uid, overlap_s, match_dir, conn_state, history)``."""
        try:
            key, swapped = flow_key(src, sport, dst, dport, int(proto))
        except (ValueError, TypeError):
            return "unmatched", None
        lst = self.by_key.get(key)
        if not lst:
            return "unmatched", None
        f0, f1 = float(start_s), float(start_s) + max(float(dur_s or 0.0), 0.0)
        cands = []
        # Las conexiones estan ordenadas por inicio; se recorre desde la primera
        # que podria solapar (inicio >= f0 - tol - duracion maxima) hasta f1 + tol.
        i = bisect_left(lst, (f0 - tol - self.max_dur,))
        while i < len(lst) and lst[i][0] <= f1 + tol:
            z = lst[i]
            if z[1] >= f0 - tol:
                cands.append((min(f1, z[1]) - max(f0, z[0]), abs(f0 - z[0]), z[2], z[3], z[4], z))
            i += 1
        if not cands:
            return "unmatched", None
        status, best = choose(cands)
        z = best[5]
        return status, {"label": z[3], "detailed": z[4], "uid": z[2], "overlap_s": best[0],
                        "match_dir": "fwd" if z[5] == swapped else "rev",
                        "conn_state": z[6], "history": z[7]}


def write_json(path, obj) -> None:
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, default=str)
    os.replace(tmp, str(path))

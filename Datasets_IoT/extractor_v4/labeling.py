"""Etiquetado de flujos, separado del calculo de caracteristicas.

Un etiquetador es cualquier invocable ``labeler(row, start_s=None) -> (Label, Detailed_Label) | None``
que recibe la fila ya calculada (lista en el orden del contrato; las siete
primeras posiciones son Flow ID, Src IP, Src Port, Dst IP, Dst Port, Protocol,
Timestamp en ambos contratos) y, en modo legacy_v2, el inicio del flujo en
segundos Unix. ``row_dict(row)`` la convierte en diccionario por nombre.

Incluidos:

- ``FileLabeler``: una etiqueta fija para todo el archivo (CICIoT2023,
  Edge-IIoTset: la etiqueta sale del nombre del PCAP).
- ``RuleLabeler``: reglas por IP, puerto, protocolo y ventana temporal; gana la
  primera que coincide (GothAM: IP del atacante + ventana del escenario).
- ``load_labeler("paquete.modulo:funcion")``: gancho para etiquetadores propios.
- ``ConnLogLabeler``: IoT-23, cruce con ``conn.log.labeled`` por 5-tupla y
  solapamiento temporal (delegado en ``connlog.py``).
"""
from __future__ import annotations

import importlib
import ipaddress
import json
from datetime import datetime, timezone

from .contract import LEGACY_COLUMNS, MODE_V3, V3_NAMES


_IX_V3 = {n: i for i, n in enumerate(V3_NAMES)}


def row_dict(row, mode: str = MODE_V3) -> dict:
    """Fila como diccionario {columna: valor}, para etiquetadores propios."""
    return dict(zip(V3_NAMES if mode == MODE_V3 else LEGACY_COLUMNS, row))


class FileLabeler:
    """Misma etiqueta para todos los flujos del archivo."""

    def __init__(self, label: str, detailed_label: str | None = None):
        self.label = label
        self.detailed = detailed_label if detailed_label is not None else label

    def __call__(self, row, start_s=None):
        return (self.label, self.detailed)

    def describe(self) -> dict:
        return {"type": "file", "label": self.label, "detailed_label": self.detailed}


def _parse_time(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)   # sin zona: se asume UTC
    return dt.timestamp()


def _nets(v):
    if v is None:
        return None
    if isinstance(v, str):
        v = [v]
    return [ipaddress.ip_network(x, strict=False) for x in v]


def _ports(v):
    if v is None:
        return None
    if isinstance(v, int):
        return {v}
    out = set()
    for x in v if isinstance(v, (list, tuple)) else [v]:
        if isinstance(x, str) and "-" in x:
            a, b = x.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(x))
    return out


class Rule:
    """Una regla. Todos los criterios presentes deben cumplirse.

    Campos (todos opcionales salvo ``label``): ``src_ip``, ``dst_ip``, ``any_ip``
    (IP o CIDR, o lista), ``src_port``, ``dst_port``, ``any_port`` (entero,
    lista o rango "a-b"), ``protocol`` (entero o lista), ``t_start``, ``t_end``
    (segundos Unix o ISO 8601; sin zona se asume UTC; el inicio del flujo debe
    caer en ``[t_start, t_end)``), ``label``, ``detailed_label``.
    """

    def __init__(self, spec: dict):
        known = {"src_ip", "dst_ip", "any_ip", "src_port", "dst_port", "any_port",
                 "protocol", "t_start", "t_end", "label", "detailed_label", "comment"}
        extra = set(spec) - known
        if extra:
            raise ValueError(f"campos de regla desconocidos: {sorted(extra)}")
        if "label" not in spec:
            raise ValueError("toda regla necesita 'label'")
        self.spec = dict(spec)
        self.src = _nets(spec.get("src_ip"))
        self.dst = _nets(spec.get("dst_ip"))
        self.any = _nets(spec.get("any_ip"))
        self.sport = _ports(spec.get("src_port"))
        self.dport = _ports(spec.get("dst_port"))
        self.aport = _ports(spec.get("any_port"))
        pr = spec.get("protocol")
        self.proto = None if pr is None else ({pr} if isinstance(pr, int) else set(pr))
        self.t0 = _parse_time(spec.get("t_start"))
        self.t1 = _parse_time(spec.get("t_end"))
        self.label = spec["label"]
        self.detailed = spec.get("detailed_label", spec["label"])
        self.hits = 0

    def matches(self, src, dst, sport, dport, proto, start_s) -> bool:
        if self.proto is not None and proto not in self.proto:
            return False
        if self.sport is not None and sport not in self.sport:
            return False
        if self.dport is not None and dport not in self.dport:
            return False
        if self.aport is not None and sport not in self.aport and dport not in self.aport:
            return False
        if self.t0 is not None and not (start_s >= self.t0):
            return False
        if self.t1 is not None and not (start_s < self.t1):
            return False
        if self.src is not None or self.dst is not None or self.any is not None:
            s = ipaddress.ip_address(src)
            d = ipaddress.ip_address(dst)
            if self.src is not None and not any(s in n for n in self.src):
                return False
            if self.dst is not None and not any(d in n for n in self.dst):
                return False
            if self.any is not None and not any((s in n) or (d in n) for n in self.any):
                return False
        return True


class RuleLabeler:
    """Etiqueta por reglas; gana la primera coincidencia. Sin coincidencia se
    usa ``default`` (por defecto, etiqueta vacia = sin etiquetar)."""

    def __init__(self, rules: list[dict], default: tuple[str, str] = ("", ""), mode: str = MODE_V3):
        self.rules = [Rule(r) for r in rules]
        self.default = tuple(default)
        self.mode = mode
        self.default_hits = 0

    @classmethod
    def from_json(cls, path: str, mode: str = MODE_V3) -> "RuleLabeler":
        """Archivo JSON: ``{"default": {"label": .., "detailed_label": ..}, "rules": [..]}``."""
        with open(path, "r", encoding="utf-8") as f:
            spec = json.load(f)
        d = spec.get("default") or {}
        default = (d.get("label", ""), d.get("detailed_label", d.get("label", "")))
        return cls(spec.get("rules", []), default, mode)

    def __call__(self, row, start_s=None):
        # Las siete primeras columnas son iguales en ambos contratos.
        src, sport, dst, dport, proto = row[1], row[2], row[3], row[4], row[5]
        if start_s is None:
            start_s = row[_IX_V3["Flow Start Us"]] / 1e6
        for r in self.rules:
            if r.matches(src, dst, sport, dport, proto, start_s):
                r.hits += 1
                return (r.label, r.detailed)
        self.default_hits += 1
        return self.default

    def describe(self) -> dict:
        return {"type": "rules", "default": list(self.default),
                "rules": [dict(r.spec, hits=r.hits) for r in self.rules],
                "default_hits": self.default_hits}


class ConnLogLabeler:
    """IoT-23: cruza cada flujo con el ``conn.log.labeled`` de Zeek (ver
    ``connlog.py``). Misma 5-tupla en cualquiera de los dos sentidos, mismo
    protocolo y solapamiento temporal entre ``[inicio, inicio + duracion]`` del
    flujo y de la conexion, con tolerancia ``tolerance_s``. Si varias conexiones
    solapan gana la de mayor solapamiento; si sus etiquetas difieren es un
    conflicto. Sin coincidencia o con conflicto devuelve ``unmatched`` /
    ``conflict`` (por defecto etiqueta vacia = sin etiquetar): nunca asigna una
    etiqueta por defecto.

    Carga el log en memoria: sirve para capturas de hasta ``max_rows``
    conexiones. El reetiquetado masivo se hace con
    ``training_v4/relabel_iot23.py`` (DuckDB)."""

    def __init__(self, conn_log_path: str, tolerance_s: float = 2.0, clock_offset_s: float = 0.0,
                 mode: str = MODE_V3, unmatched: tuple[str, str] = ("", ""),
                 conflict: tuple[str, str] = ("", ""), max_rows: int = 5_000_000):
        from .connlog import ConnLogIndex
        self.conn_log_path = conn_log_path
        self.tolerance_s = float(tolerance_s)
        self.clock_offset_s = float(clock_offset_s)
        self.mode = mode
        self.unmatched, self.conflict = tuple(unmatched), tuple(conflict)
        names = V3_NAMES if mode == MODE_V3 else LEGACY_COLUMNS
        self._ix_dur = names.index("Flow Duration")          # microsegundos en ambos contratos
        self.index = ConnLogIndex.from_path(conn_log_path, max_rows=max_rows)
        self.counts = {"matched": 0, "unmatched": 0, "conflict": 0}

    def __call__(self, row, start_s=None):
        src, sport, dst, dport, proto = row[1], row[2], row[3], row[4], row[5]
        if start_s is None:
            start_s = row[_IX_V3["Flow Start Us"]] / 1e6
        try:
            dur_s = float(row[self._ix_dur] or 0.0) / 1e6
        except (TypeError, ValueError):
            dur_s = 0.0
        status, m = self.index.lookup(src, sport, dst, dport, proto,
                                      start_s + self.clock_offset_s, dur_s, self.tolerance_s)
        self.counts[status] += 1
        if status == "matched":
            return (m["label"], m["detailed"])
        return self.conflict if status == "conflict" else self.unmatched

    def describe(self) -> dict:
        return {"type": "conn_log", "path": self.conn_log_path, "tolerance_s": self.tolerance_s,
                "clock_offset_s": self.clock_offset_s, "connections": self.index.rows,
                "counts": dict(self.counts)}


def load_labeler(spec: str):
    """Carga ``paquete.modulo:objeto``. El objeto es el etiquetador o una
    fabrica sin argumentos que lo devuelve (si tiene atributo ``factory = True``)."""
    mod, _, name = spec.partition(":")
    if not name:
        raise ValueError("formato esperado: paquete.modulo:funcion")
    obj = getattr(importlib.import_module(mod), name)
    return obj() if getattr(obj, "factory", False) else obj


def build_labeler(label=None, detailed_label=None, rules_path=None, hook=None, mode=MODE_V3):
    """Construye el etiquetador a partir de las opciones de la CLI (una sola via)."""
    given = [x for x in (label, rules_path, hook) if x]
    if len(given) > 1:
        raise ValueError("usar solo una via de etiquetado: --label, --label-rules o --labeler")
    if label:
        return FileLabeler(label, detailed_label)
    if rules_path:
        return RuleLabeler.from_json(rules_path, mode)
    if hook:
        return load_labeler(hook)
    return None

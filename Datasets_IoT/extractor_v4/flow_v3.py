"""Tabla de flujos del contrato ``cicflow_base_v3``.

Estado por flujo acotado: solo acumuladores (conteo, suma, suma de cuadrados,
minimo, maximo), nunca listas por paquete. Los tiempos son microsegundos
enteros y las longitudes enteros, de modo que medias y varianzas salen de
aritmetica entera exacta y el resultado no depende del orden de las sumas.

Cierre de flujos (todo evaluado con el reloj de los paquetes):

- ``idle``: sin paquetes durante mas de ``idle_timeout_s``.
- ``active``: el flujo supera ``active_timeout_s`` desde su primer paquete; el
  paquete que lo cruza abre un flujo nuevo. 0 lo desactiva.
- ``rst`` / ``fin``: TCP con RST, o con FIN visto en ambos sentidos. El flujo
  queda *terminado* y aun absorbe los paquetes de cola (ACK final,
  retransmisiones, RST repetidos) durante ``tcp_close_linger_s``; un SYN nuevo
  o cualquier paquete pasado ese margen abre un flujo nuevo.
- ``syn_reuse``: un SYN puro con numero de secuencia distinto del SYN inicial
  (reutilizacion de la 5-tupla sin cierre visible).
- ``evicted``: la tabla supero ``max_active_flows`` y se expulsaron los mas
  inactivos. ``eof``/``cut``: fin de la entrada o corte por cuota/limite.

El contenido de cada flujo no depende de cada cuanto se barre la tabla: las
mismas condiciones se comprueban de forma perezosa cuando llega un paquete.
"""
from __future__ import annotations

import socket
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from math import sqrt

from . import EXTRACTOR_VERSION
from .contract import CONTRACT_V3, CONTRACT_V3_VERSION, DEFAULTS, V3_NAMES

_FIN, _SYN, _RST, _PSH, _ACK, _URG, _ECE, _CWR = 1, 2, 4, 8, 16, 32, 64, 128
_NAN = float("nan")
CONTRACT_TAG = f"{CONTRACT_V3}@{CONTRACT_V3_VERSION}"
IDX_LABEL = V3_NAMES.index("Label")
IDX_DETAILED = V3_NAMES.index("Detailed_Label")


@dataclass
class FlowConfig:
    idle_timeout_s: float = DEFAULTS["idle_timeout_s"]
    active_timeout_s: float = DEFAULTS["active_timeout_s"]
    tcp_close: bool = DEFAULTS["tcp_close"]
    tcp_close_linger_s: float = DEFAULTS["tcp_close_linger_s"]
    split_on_new_syn: bool = DEFAULTS["split_on_new_syn"]
    activity_timeout_s: float = DEFAULTS["activity_timeout_s"]
    ddof: int = DEFAULTS["ddof"]
    bulk_min_packets: int = DEFAULTS["bulk_min_packets"]
    bulk_max_gap_s: float = DEFAULTS["bulk_max_gap_s"]
    subflow_gap_s: float = DEFAULTS["subflow_gap_s"]
    zero_duration_rates: str = DEFAULTS["zero_duration_rates"]   # "zero" | "nan"
    max_active_flows: int = DEFAULTS["max_active_flows"]
    scan_interval_s: float = 10.0   # no cambia el contenido de los flujos

    def to_dict(self) -> dict:
        return asdict(self)

    def is_contract_default(self) -> bool:
        d = self.to_dict()
        return all(d[k] == v for k, v in DEFAULTS.items())


class _Dir:
    """Acumuladores de un sentido."""
    __slots__ = (
        "n", "pay_s", "pay_q", "pay_min", "pay_max",
        "ip_s", "ip_q", "ip_min", "ip_max", "frame_s", "l4_s", "l3_s", "seg_min",
        "t_prev", "iat_n", "iat_s", "iat_q", "iat_min", "iat_max",
        "psh", "urg", "init_win", "act_data", "fin", "syn_seq",
        "bk_start", "bk_cnt_h", "bk_size_h", "bk_last",
        "bk_count", "bk_pkts", "bk_size", "bk_dur",
    )

    def __init__(self):
        self.n = 0
        self.pay_s = self.pay_q = 0
        self.pay_min = self.pay_max = 0
        self.ip_s = self.ip_q = 0
        self.ip_min = self.ip_max = 0
        self.frame_s = self.l4_s = self.l3_s = 0
        self.seg_min = -1
        self.t_prev = 0
        self.iat_n = self.iat_s = self.iat_q = 0
        self.iat_min = self.iat_max = 0
        self.psh = self.urg = 0
        self.init_win = -1
        self.act_data = 0
        self.fin = False
        self.syn_seq = -1
        self.bk_start = -1
        self.bk_cnt_h = self.bk_size_h = 0
        self.bk_last = -1
        self.bk_count = self.bk_pkts = self.bk_size = self.bk_dur = 0


class Flow:
    __slots__ = (
        "src", "dst", "sport", "dport", "proto", "ipver", "smac", "dmac", "link",
        "t_start", "t_prev", "t_min", "t_max",
        "iat_s", "iat_q", "iat_min", "iat_max",
        "f", "b",
        "fin", "syn", "rst", "psh", "ack", "urg", "cwr", "ece",
        "act_start", "act_end", "act", "idle", "sf_gaps", "frag",
        "state", "term_ts", "term_reason",
    )

    def __init__(self, p, ts):
        self.ipver = p[0]
        self.src = p[1]
        self.dst = p[2]
        self.proto = p[3]
        self.sport = p[4]
        self.dport = p[5]
        self.link = p[13]
        self.smac = p[14]
        self.dmac = p[15]
        self.t_start = self.t_prev = self.t_min = self.t_max = ts
        self.iat_s = self.iat_q = 0
        self.iat_min = self.iat_max = -1
        self.f = _Dir()
        self.b = None
        self.fin = self.syn = self.rst = self.psh = 0
        self.ack = self.urg = self.cwr = self.ece = 0
        self.act_start = self.act_end = ts
        self.act = None     # [n, suma, suma2, min, max]
        self.idle = None
        self.sf_gaps = 0
        self.frag = 0
        self.state = 0
        self.term_ts = 0
        self.term_reason = None


def _acc_add(acc, v):
    if acc is None:
        return [1, v, v * v, v, v]
    acc[0] += 1
    acc[1] += v
    acc[2] += v * v
    if v < acc[3]:
        acc[3] = v
    if v > acc[4]:
        acc[4] = v
    return acc


def _var(n, s, q, ddof):
    """Varianza exacta a partir de sumas enteras."""
    d = n - ddof
    if d <= 0 or n < 1:
        return 0.0
    num = n * q - s * s
    if num <= 0:
        return 0.0
    return num / (n * d)


def _mac(b):
    return b.hex(":") if b else ""


_ip_cache: dict = {}


def ip_str(b: bytes) -> str:
    s = _ip_cache.get(b)
    if s is None:
        if len(_ip_cache) > 200_000:
            _ip_cache.clear()
        s = socket.inet_ntop(socket.AF_INET if len(b) == 4 else socket.AF_INET6, b)
        _ip_cache[b] = s
    return s


def iso_us(ts_us: int) -> str:
    sec, us = divmod(ts_us, 1_000_000)
    try:
        return datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{us:06d}Z"
    except (OverflowError, OSError, ValueError):
        return str(ts_us)


class FlowTable:
    """Tabla de flujos bidireccionales. ``add`` consume paquetes ya decodificados;
    las filas cerradas se acumulan en ``self.rows`` (quien llama las vacia)."""

    def __init__(self, cfg: FlowConfig | None = None, capture_id: str = "", labeler=None):
        self.cfg = cfg or FlowConfig()
        c = self.cfg
        if c.ddof not in (0, 1):
            raise ValueError("ddof debe ser 0 o 1")
        if c.zero_duration_rates not in ("zero", "nan"):
            raise ValueError("zero_duration_rates debe ser 'zero' o 'nan'")
        self.capture_id = capture_id
        self.labeler = labeler
        self.flows: dict = {}
        self.rows: list = []
        self.fragmap: dict = {}
        self._idle = int(c.idle_timeout_s * 1e6)
        self._active = int(c.active_timeout_s * 1e6)
        self._linger = int(c.tcp_close_linger_s * 1e6)
        self._act = int(c.activity_timeout_s * 1e6)
        self._bgap = int(c.bulk_max_gap_s * 1e6)
        self._sgap = int(c.subflow_gap_s * 1e6)
        self._scan = max(1, int(c.scan_interval_s * 1e6))
        self._next_scan = None
        self.now = 0
        self.packets = 0
        self.flows_emitted = 0
        self.close_reasons: dict = {}
        self.counters = {"frag_packets": 0, "frag_unmapped": 0, "ts_regressions": 0,
                         "evictions": 0, "single_packet_flows": 0, "zero_duration_flows": 0}

    # ------------------------------------------------------------------ add
    def add(self, ts, p, framelen):
        self.packets += 1
        if ts > self.now:
            self.now = ts
            ns = self._next_scan
            if ns is None:
                self._next_scan = ts + self._scan
            elif ts >= ns:
                self.expire(ts)
                self._next_scan = ts + self._scan
        src = p[1]
        dst = p[2]
        proto = p[3]
        sport = p[4]
        dport = p[5]
        frag = p[16]
        if frag:
            self.counters["frag_packets"] += 1
            fm = self.fragmap
            fk = (src, dst, proto, p[17])
            if frag == 1:
                if len(fm) > 8192:
                    lim = ts - 60_000_000
                    for k in [k for k, v in fm.items() if v[2] < lim]:
                        del fm[k]
                    if len(fm) > 8192:
                        fm.clear()
                fm[fk] = (sport, dport, ts)
            else:
                m = fm.get(fk)
                if m is not None:
                    sport = m[0]
                    dport = m[1]
                else:
                    self.counters["frag_unmapped"] += 1
        if (src, sport) <= (dst, dport):
            key = (proto, src, sport, dst, dport)
        else:
            key = (proto, dst, dport, src, sport)
        flags = p[10]
        flows = self.flows
        fl = flows.get(key)
        if fl is not None:
            reason = None
            if ts - fl.t_max > self._idle:
                reason = fl.term_reason if fl.state else "idle"
            elif self._active and ts - fl.t_start > self._active:
                reason = "active"
            elif fl.state:
                if (flags & _SYN) or ts - fl.term_ts > self._linger:
                    reason = fl.term_reason
            elif (flags & 0x12) == _SYN and proto == 6 and self.cfg.split_on_new_syn:
                fwd0 = (src == fl.src and sport == fl.sport)
                d0 = fl.f if fwd0 else fl.b
                seq = p[12]
                mine = d0.syn_seq if d0 is not None else -1
                if mine != -1:
                    if mine != seq:
                        reason = "syn_reuse"
                else:
                    o0 = fl.b if fwd0 else fl.f
                    if o0 is None or o0.syn_seq == -1:
                        reason = "syn_reuse"   # flujo empezado a mitad y luego un SYN
            if reason is not None:
                self._emit(fl, reason)
                fl = None
        if fl is None:
            if len(flows) >= self.cfg.max_active_flows:
                self._evict(ts)
            fl = Flow(p, ts)
            fl.sport = sport
            fl.dport = dport
            flows[key] = fl
            d = fl.f
            fwd = True
            delta = 0
            first = True
        else:
            first = False
            fwd = (src == fl.src and sport == fl.sport)
            if fwd:
                d = fl.f
            else:
                d = fl.b
                if d is None:
                    d = fl.b = _Dir()
                    if fl.dmac is None:
                        fl.dmac = p[14]
            # --- tiempos del flujo completo ---
            delta = ts - fl.t_prev
            if delta < 0:
                delta = 0
                self.counters["ts_regressions"] += 1
                if ts < fl.t_min:
                    fl.t_min = ts
            else:
                fl.t_prev = ts
                if ts > fl.t_max:
                    fl.t_max = ts
            fl.iat_s += delta
            fl.iat_q += delta * delta
            if fl.iat_min < 0:
                fl.iat_min = fl.iat_max = delta
            elif delta < fl.iat_min:
                fl.iat_min = delta
            elif delta > fl.iat_max:
                fl.iat_max = delta
            if delta > self._sgap:
                fl.sf_gaps += 1
            if delta >= self._act:
                per = fl.act_end - fl.act_start
                if per > 0:
                    fl.act = _acc_add(fl.act, per)
                fl.idle = _acc_add(fl.idle, delta)
                fl.act_start = fl.act_end = ts
            elif ts > fl.act_end:
                fl.act_end = ts

        pay = p[8]
        iplen = p[9]
        l4 = p[7]
        # --- acumuladores del sentido ---
        if d.n == 0:
            d.n = 1
            d.pay_s = d.pay_min = d.pay_max = pay
            d.pay_q = pay * pay
            d.ip_s = d.ip_min = d.ip_max = iplen
            d.ip_q = iplen * iplen
            d.init_win = p[11]
            d.t_prev = ts
        else:
            d.n += 1
            d.pay_s += pay
            d.pay_q += pay * pay
            if pay < d.pay_min:
                d.pay_min = pay
            elif pay > d.pay_max:
                d.pay_max = pay
            d.ip_s += iplen
            d.ip_q += iplen * iplen
            if iplen < d.ip_min:
                d.ip_min = iplen
            elif iplen > d.ip_max:
                d.ip_max = iplen
            dd = ts - d.t_prev
            if dd < 0:
                dd = 0
            else:
                d.t_prev = ts
            if d.iat_n == 0:
                d.iat_min = d.iat_max = dd
            elif dd < d.iat_min:
                d.iat_min = dd
            elif dd > d.iat_max:
                d.iat_max = dd
            d.iat_n += 1
            d.iat_s += dd
            d.iat_q += dd * dd
        d.frame_s += framelen
        d.l4_s += l4
        d.l3_s += p[6]
        if frag:
            fl.frag += 1
        if frag != 2 and (d.seg_min < 0 or l4 < d.seg_min):
            d.seg_min = l4
        if pay > 0:
            d.act_data += 1
        # --- rafagas (bulk), definicion de CICFlowMeter ---
        o = fl.b if fwd else fl.f
        if d.bk_start >= 0 and o is not None and o.bk_last > d.bk_start:
            d.bk_start = -1
        if pay > 0:
            if d.bk_start < 0 or ts - d.bk_last > self._bgap:
                d.bk_start = ts
                d.bk_cnt_h = 1
                d.bk_size_h = pay
            else:
                d.bk_cnt_h += 1
                d.bk_size_h += pay
                mp = self.cfg.bulk_min_packets
                if d.bk_cnt_h == mp:
                    d.bk_count += 1
                    d.bk_pkts += mp
                    d.bk_size += d.bk_size_h
                    d.bk_dur += ts - d.bk_start
                elif d.bk_cnt_h > mp:
                    d.bk_pkts += 1
                    d.bk_size += pay
                    d.bk_dur += ts - d.bk_last
            d.bk_last = ts
        # --- banderas y estado TCP ---
        if flags:
            if flags & _PSH:
                d.psh += 1
                fl.psh += 1
            if flags & _ACK:
                fl.ack += 1
            if flags & _SYN:
                fl.syn += 1
                if not (flags & _ACK) or d.syn_seq == -1:
                    d.syn_seq = p[12]
            if flags & _URG:
                d.urg += 1
                fl.urg += 1
            if flags & _CWR:
                fl.cwr += 1
            if flags & _ECE:
                fl.ece += 1
            if flags & 5:
                if flags & _FIN:
                    fl.fin += 1
                    d.fin = True
                if flags & _RST:
                    fl.rst += 1
                if self.cfg.tcp_close and not fl.state:
                    if flags & _RST:
                        fl.state = 1
                        fl.term_ts = ts
                        fl.term_reason = "rst"
                    elif fl.b is not None and fl.f.fin and fl.b.fin:
                        fl.state = 1
                        fl.term_ts = ts
                        fl.term_reason = "fin"

    # ------------------------------------------------------------ expiracion
    def expire(self, now):
        """Cierra los flujos que ya cumplen una condicion de cierre a ``now`` (us)."""
        idle = self._idle
        active = self._active
        linger = self._linger
        out = []
        for k, fl in self.flows.items():
            if now - fl.t_max > idle:
                out.append((k, fl.term_reason if fl.state else "idle"))
            elif fl.state and now - fl.term_ts > linger:
                out.append((k, fl.term_reason))
            elif active and now - fl.t_start > active:
                out.append((k, "active"))   # el siguiente paquete lo cortaria igual
        flows = self.flows
        for k, r in out:
            self._emit(flows.pop(k), r, popped=True)
        return len(out)

    def _evict(self, now):
        self.expire(now)
        flows = self.flows
        if len(flows) < self.cfg.max_active_flows:
            return
        nvict = max(1, len(flows) // 10)
        victims = sorted(flows.items(), key=lambda kv: kv[1].t_max)[:nvict]
        for k, fl in victims:
            del flows[k]
            self._emit(fl, "evicted", popped=True)
        self.counters["evictions"] += nvict

    def flush_all(self, reason="eof"):
        """Cierra todo lo que queda. Los flujos ya terminados conservan su motivo."""
        flows = self.flows
        for fl in flows.values():
            self._emit(fl, fl.term_reason if fl.state else reason, popped=True)
        flows.clear()

    def _emit(self, fl, reason, popped=False):
        # Nota: cuando no viene de ``expire``, el flujo sigue en el dict y quien
        # llama lo sobrescribe con el flujo nuevo de la misma clave.
        row = self.to_row(fl, reason)
        if self.labeler is not None:
            lab = self.labeler(row)
            if lab is not None:
                row[IDX_LABEL] = lab[0]
                row[IDX_DETAILED] = lab[1]
        self.rows.append(row)
        self.flows_emitted += 1
        cr = self.close_reasons
        cr[reason] = cr.get(reason, 0) + 1

    # ---------------------------------------------------------------- fila
    def to_row(self, fl, reason):
        ddof = self.cfg.ddof
        f = fl.f
        b = fl.b
        nf = f.n
        dur = fl.t_max - fl.t_min
        if b is not None:
            nb = b.n
            n = nf + nb
            pay_s = f.pay_s + b.pay_s
            pay_q = f.pay_q + b.pay_q
            pmin = f.pay_min if f.pay_min < b.pay_min else b.pay_min
            pmax = f.pay_max if f.pay_max > b.pay_max else b.pay_max
            b_stats = (float(b.pay_max), float(b.pay_min), b.pay_s / nb, sqrt(_var(nb, b.pay_s, b.pay_q, ddof)))
            b_ip = (float(b.ip_max), float(b.ip_min), b.ip_s / nb, sqrt(_var(nb, b.ip_s, b.ip_q, ddof)))
            if b.iat_n:
                b_iat = (float(b.iat_s), b.iat_s / b.iat_n, sqrt(_var(b.iat_n, b.iat_s, b.iat_q, ddof)),
                         float(b.iat_max), float(b.iat_min))
            else:
                b_iat = (0.0, 0.0, 0.0, 0.0, 0.0)
            b_pay = b.pay_s
            b_seg_avg = b.pay_s / nb
            b_bulk = (b.bk_size / b.bk_count if b.bk_count else 0.0,
                      b.bk_pkts / b.bk_count if b.bk_count else 0.0,
                      b.bk_size / (b.bk_dur / 1e6) if b.bk_dur > 0 else 0.0)
            b_misc = (b.psh, b.urg, b.l4_s, b.init_win, b.l3_s, b.ip_s, b.frame_s, b.bk_count)
        else:
            nb = 0
            n = nf
            pay_s = f.pay_s
            pay_q = f.pay_q
            pmin = f.pay_min
            pmax = f.pay_max
            b_stats = b_ip = (0.0, 0.0, 0.0, 0.0)
            b_iat = (0.0, 0.0, 0.0, 0.0, 0.0)
            b_pay = 0
            b_seg_avg = 0.0
            b_bulk = (0.0, 0.0, 0.0)
            b_misc = (0, 0, 0, -1, 0, 0, 0, 0)

        zero = dur <= 0
        single = n == 1
        if zero:
            r0 = 0.0 if self.cfg.zero_duration_rates == "zero" else _NAN
            byts_s = pkts_s = fpkts_s = bpkts_s = r0
            self.counters["zero_duration_flows"] += 1
            if single:
                self.counters["single_packet_flows"] += 1
        else:
            ds = dur / 1e6
            byts_s = pay_s / ds
            pkts_s = n / ds
            fpkts_s = nf / ds
            bpkts_s = nb / ds

        ni = n - 1
        if ni > 0:
            fi = (fl.iat_s / ni, sqrt(_var(ni, fl.iat_s, fl.iat_q, ddof)), float(fl.iat_max), float(fl.iat_min))
        else:
            fi = (0.0, 0.0, 0.0, 0.0)
        if f.iat_n:
            f_iat = (float(f.iat_s), f.iat_s / f.iat_n, sqrt(_var(f.iat_n, f.iat_s, f.iat_q, ddof)),
                     float(f.iat_max), float(f.iat_min))
        else:
            f_iat = (0.0, 0.0, 0.0, 0.0, 0.0)

        act = fl.act
        per = fl.act_end - fl.act_start
        if per > 0:
            act = _acc_add(list(act) if act else None, per)
        if act:
            a = (act[1] / act[0], sqrt(_var(act[0], act[1], act[2], ddof)), float(act[4]), float(act[3]))
        else:
            a = (0.0, 0.0, 0.0, 0.0)
        idl = fl.idle
        if idl:
            i = (idl[1] / idl[0], sqrt(_var(idl[0], idl[1], idl[2], ddof)), float(idl[4]), float(idl[3]))
        else:
            i = (0.0, 0.0, 0.0, 0.0)

        pvar = _var(n, pay_s, pay_q, ddof)
        sfc = fl.sf_gaps + 1
        src = ip_str(fl.src)
        dst = ip_str(fl.dst)
        return [
            f"{src}-{dst}-{fl.sport}-{fl.dport}-{fl.proto}", src, fl.sport, dst, fl.dport,
            fl.proto, iso_us(fl.t_start),
            float(dur), nf, nb, float(f.pay_s), float(b_pay),
            float(f.pay_max), float(f.pay_min), f.pay_s / nf, sqrt(_var(nf, f.pay_s, f.pay_q, ddof)),
            b_stats[0], b_stats[1], b_stats[2], b_stats[3],
            byts_s, pkts_s,
            fi[0], fi[1], fi[2], fi[3],
            f_iat[0], f_iat[1], f_iat[2], f_iat[3], f_iat[4],
            b_iat[0], b_iat[1], b_iat[2], b_iat[3], b_iat[4],
            f.psh, b_misc[0], f.urg, b_misc[1],
            f.l4_s, b_misc[2],
            fpkts_s, bpkts_s,
            float(pmin), float(pmax), pay_s / n, sqrt(pvar), pvar,
            fl.fin, fl.syn, fl.rst, fl.psh, fl.ack, fl.urg, fl.cwr, fl.ece,
            nb / nf, pay_s / n, f.pay_s / nf, b_seg_avg,
            f.bk_size / f.bk_count if f.bk_count else 0.0,
            f.bk_pkts / f.bk_count if f.bk_count else 0.0,
            f.bk_size / (f.bk_dur / 1e6) if f.bk_dur > 0 else 0.0,
            b_bulk[0], b_bulk[1], b_bulk[2],
            nf / sfc, f.pay_s / sfc, nb / sfc, b_pay / sfc,
            f.init_win, b_misc[3],
            f.act_data, f.seg_min if f.seg_min > 0 else 0,
            a[0], a[1], a[2], a[3],
            i[0], i[1], i[2], i[3],
            1 if single else 0, 1 if zero else 0,
            f.l3_s, b_misc[4], f.ip_s, b_misc[5], f.frame_s, b_misc[6], fl.link,
            float(f.ip_max), float(f.ip_min), f.ip_s / nf, sqrt(_var(nf, f.ip_s, f.ip_q, ddof)),
            b_ip[0], b_ip[1], b_ip[2], b_ip[3],
            sfc, f.bk_count, b_misc[7], fl.frag,
            fl.ipver, _mac(fl.smac), _mac(fl.dmac), fl.t_start, fl.t_max,
            reason, self.capture_id, EXTRACTOR_VERSION, CONTRACT_TAG,
            "", "",
        ]

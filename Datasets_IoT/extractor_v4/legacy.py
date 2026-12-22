"""Modo ``legacy_v2``: reproduce la salida de ``pcap_to_cicflowmeter2.py``.

Es un porte fiel de la logica del extractor de la tesis (mismas operaciones de
numpy, mismo orden de cierre y de escritura), con tres diferencias deliberadas:

1. Nunca borra el PCAP de entrada (defecto X1 del informe).
2. No borra el CSV de salida cuando no hay flujos (lo decide quien llama).
3. Cuenta los paquetes descartados por motivo, cosa que el original no hacia.

Usa los lectores y decodificadores de ``dpkt`` igual que el original, para que
las marcas de tiempo en coma flotante y las decisiones de parseo sean identicas.
No se debe "mejorar" nada aqui: los defectos X2-X8 forman parte de la semantica.
"""
from __future__ import annotations

import socket
import struct
from datetime import datetime, timezone

import dpkt
import numpy as np

from .contract import LEGACY_COLUMNS

LEGACY_FLOW_TIMEOUT = 120
LEGACY_ACTIVITY_TIMEOUT = 5.0
LEGACY_FLUSH_INTERVAL = 70_000

_TH_FIN = dpkt.tcp.TH_FIN
_TH_SYN = dpkt.tcp.TH_SYN
_TH_RST = dpkt.tcp.TH_RST
_TH_PUSH = dpkt.tcp.TH_PUSH
_TH_ACK = dpkt.tcp.TH_ACK
_TH_URG = dpkt.tcp.TH_URG
_TH_ECE = dpkt.tcp.TH_ECE
_TH_CWR = dpkt.tcp.TH_CWR


def inet_to_str(inet):
    try:
        return socket.inet_ntop(socket.AF_INET, inet)
    except (ValueError, OSError):
        try:
            return socket.inet_ntop(socket.AF_INET6, inet)
        except (ValueError, OSError):
            return "0.0.0.0"


def extraer_ip_packet(buf, linktype):
    try:
        if linktype == 1:
            eth = dpkt.ethernet.Ethernet(buf)
            if isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                return eth.data
            return None
        elif linktype in (101, 12, 14, dpkt.pcap.DLT_RAW):
            try:
                return dpkt.ip.IP(buf)
            except Exception:
                try:
                    return dpkt.ip6.IP6(buf)
                except Exception:
                    return None
        elif linktype in (113, dpkt.pcap.DLT_LINUX_SLL):
            sll = dpkt.sll.SLL(buf)
            if isinstance(sll.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                return sll.data
            return None
        elif linktype == 0:
            if len(buf) > 4:
                try:
                    return dpkt.ip.IP(buf[4:])
                except Exception:
                    return None
        else:
            try:
                return dpkt.ip.IP(buf)
            except Exception:
                return None
    except Exception:
        return None


class FlowRecord:
    __slots__ = [
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "start_time", "last_seen",
        "fwd_timestamps", "bwd_timestamps",
        "fwd_pkt_lens", "bwd_pkt_lens",
        "fwd_header_total", "bwd_header_total",
        "fwd_psh_cnt", "bwd_psh_cnt", "fwd_urg_cnt", "bwd_urg_cnt",
        "fin_cnt", "syn_cnt", "rst_cnt", "psh_cnt",
        "ack_cnt", "urg_cnt", "cwe_cnt", "ece_cnt",
        "init_fwd_win", "init_bwd_win",
        "fwd_act_data_pkts", "fwd_seg_size_min", "_got_first_bwd",
    ]

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol, timestamp):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.start_time = timestamp
        self.last_seen = timestamp
        self.fwd_timestamps = []
        self.bwd_timestamps = []
        self.fwd_pkt_lens = []
        self.bwd_pkt_lens = []
        self.fwd_header_total = 0
        self.bwd_header_total = 0
        self.fwd_psh_cnt = 0
        self.bwd_psh_cnt = 0
        self.fwd_urg_cnt = 0
        self.bwd_urg_cnt = 0
        self.fin_cnt = 0
        self.syn_cnt = 0
        self.rst_cnt = 0
        self.psh_cnt = 0
        self.ack_cnt = 0
        self.urg_cnt = 0
        self.cwe_cnt = 0
        self.ece_cnt = 0
        self.init_fwd_win = -1
        self.init_bwd_win = -1
        self.fwd_act_data_pkts = 0
        self.fwd_seg_size_min = 0x7FFFFFFF
        self._got_first_bwd = False

    def add_fwd(self, timestamp, pkt_len, header_len, flags, tcp_win, payload_len):
        self.fwd_timestamps.append(timestamp)
        self.fwd_pkt_lens.append(pkt_len)
        self.fwd_header_total += header_len
        self.last_seen = timestamp
        if flags:
            if flags & _TH_PUSH: self.fwd_psh_cnt += 1
            if flags & _TH_URG: self.fwd_urg_cnt += 1
            self._count_flags(flags)
        if self.init_fwd_win == -1 and tcp_win is not None:
            self.init_fwd_win = tcp_win
        if payload_len > 0:
            self.fwd_act_data_pkts += 1
        if header_len < self.fwd_seg_size_min:
            self.fwd_seg_size_min = header_len

    def add_bwd(self, timestamp, pkt_len, header_len, flags, tcp_win):
        self.bwd_timestamps.append(timestamp)
        self.bwd_pkt_lens.append(pkt_len)
        self.bwd_header_total += header_len
        self.last_seen = timestamp
        if flags:
            if flags & _TH_PUSH: self.bwd_psh_cnt += 1
            if flags & _TH_URG: self.bwd_urg_cnt += 1
            self._count_flags(flags)
        if not self._got_first_bwd and tcp_win is not None:
            self.init_bwd_win = tcp_win
            self._got_first_bwd = True

    def _count_flags(self, flags):
        if flags & _TH_FIN: self.fin_cnt += 1
        if flags & _TH_SYN: self.syn_cnt += 1
        if flags & _TH_RST: self.rst_cnt += 1
        if flags & _TH_PUSH: self.psh_cnt += 1
        if flags & _TH_ACK: self.ack_cnt += 1
        if flags & _TH_URG: self.urg_cnt += 1
        if flags & _TH_CWR: self.cwe_cnt += 1
        if flags & _TH_ECE: self.ece_cnt += 1


def _safe_stats(arr):
    if not arr:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    a = np.asarray(arr, dtype=np.float64)
    return float(a.max()), float(a.min()), float(a.mean()), float(a.std()), float(a.var())


def _safe_iat(timestamps):
    if len(timestamps) < 2:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    iats = np.diff(timestamps) * 1e6
    return float(iats.sum()), float(iats.mean()), float(iats.std()), float(iats.max()), float(iats.min())


def _compute_active_idle(all_ts):
    if len(all_ts) < 2:
        return (0.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 0.0)
    ts = np.sort(all_ts)
    iats = np.diff(ts)
    active_p = []
    idle_p = []
    cs = ts[0]; ce = ts[0]
    for i, iat in enumerate(iats):
        if iat < LEGACY_ACTIVITY_TIMEOUT:
            ce = ts[i + 1]
        else:
            ad = (ce - cs) * 1e6
            if ad > 0: active_p.append(ad)
            idle_p.append(iat * 1e6)
            cs = ts[i + 1]; ce = ts[i + 1]
    ad = (ce - cs) * 1e6
    if ad > 0: active_p.append(ad)

    def _s(arr):
        if not arr: return (0.0, 0.0, 0.0, 0.0)
        a = np.asarray(arr)
        return float(a.mean()), float(a.std()), float(a.max()), float(a.min())
    return _s(active_p), _s(idle_p)


def flow_to_row(flow: FlowRecord):
    n_fwd = len(flow.fwd_pkt_lens)
    n_bwd = len(flow.bwd_pkt_lens)
    n_total = n_fwd + n_bwd
    if n_total == 0:
        return None

    all_ts = np.asarray(flow.fwd_timestamps + flow.bwd_timestamps, dtype=np.float64)
    all_ts.sort()
    dur_s = float(all_ts[-1] - all_ts[0]) if len(all_ts) > 1 else 0.0
    dur_us = dur_s * 1e6

    all_lens = flow.fwd_pkt_lens + flow.bwd_pkt_lens
    pkt_max, pkt_min, pkt_mean, pkt_std, pkt_var = _safe_stats(all_lens)
    fwd_max, fwd_min, fwd_mean, fwd_std, _ = _safe_stats(flow.fwd_pkt_lens)
    bwd_max, bwd_min, bwd_mean, bwd_std, _ = _safe_stats(flow.bwd_pkt_lens)

    tot_fwd = sum(flow.fwd_pkt_lens)
    tot_bwd = sum(flow.bwd_pkt_lens)
    total_bytes = tot_fwd + tot_bwd

    safe_dur = max(dur_s, 1e-9)
    flow_byts_s = total_bytes / safe_dur
    flow_pkts_s = n_total / safe_dur
    fwd_pkts_s = n_fwd / safe_dur
    bwd_pkts_s = n_bwd / safe_dur

    _, fi_mean, fi_std, fi_max, fi_min = _safe_iat(all_ts)
    fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _safe_iat(flow.fwd_timestamps)
    bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _safe_iat(flow.bwd_timestamps)

    down_up = n_bwd / n_fwd if n_fwd > 0 else 0.0
    pkt_size_avg = total_bytes / n_total
    fwd_seg_avg = tot_fwd / n_fwd if n_fwd > 0 else 0.0
    bwd_seg_avg = tot_bwd / n_bwd if n_bwd > 0 else 0.0
    fwd_seg_min = flow.fwd_seg_size_min if flow.fwd_seg_size_min != 0x7FFFFFFF else 0

    (act_m, act_s, act_mx, act_mn), (idl_m, idl_s, idl_mx, idl_mn) = _compute_active_idle(all_ts)

    flow_id = f"{flow.src_ip}-{flow.dst_ip}-{flow.src_port}-{flow.dst_port}-{flow.protocol}"
    try:
        ts_str = datetime.fromtimestamp(flow.start_time, tz=timezone.utc).strftime("%d/%m/%Y %H:%M:%S")
    except Exception:
        ts_str = str(flow.start_time)

    row = [
        flow_id, flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port,
        flow.protocol, ts_str, dur_us,
        n_fwd, n_bwd, tot_fwd, tot_bwd,
        fwd_max, fwd_min, fwd_mean, fwd_std,
        bwd_max, bwd_min, bwd_mean, bwd_std,
        flow_byts_s, flow_pkts_s,
        fi_mean, fi_std, fi_max, fi_min,
        fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min,
        bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min,
        flow.fwd_psh_cnt, flow.bwd_psh_cnt,
        flow.fwd_urg_cnt, flow.bwd_urg_cnt,
        flow.fwd_header_total, flow.bwd_header_total,
        fwd_pkts_s, bwd_pkts_s,
        pkt_min, pkt_max, pkt_mean, pkt_std, pkt_var,
        flow.fin_cnt, flow.syn_cnt, flow.rst_cnt, flow.psh_cnt,
        flow.ack_cnt, flow.urg_cnt, flow.cwe_cnt, flow.ece_cnt,
        down_up, pkt_size_avg, fwd_seg_avg, bwd_seg_avg,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        n_fwd, tot_fwd, n_bwd, tot_bwd,
        flow.init_fwd_win, flow.init_bwd_win,
        flow.fwd_act_data_pkts, fwd_seg_min,
        act_m, act_s, act_mx, act_mn,
        idl_m, idl_s, idl_mx, idl_mn,
        "",
    ]
    # Misma limpieza de inf/nan que IncrementalCSVWriter.write_flows
    for i, v in enumerate(row):
        if isinstance(v, float) and (v != v or v == float("inf") or v == float("-inf")):
            row[i] = 0.0
    return row


assert len(LEGACY_COLUMNS) == 84


class LegacyExtractor:
    """Recorre un PCAP con la logica legada y entrega filas en el orden legado.

    ``rows()`` es un generador de ``(fila, start_time, close_reason)``. Tras
    agotarlo, ``stats`` contiene los contadores.
    """

    def __init__(self, flow_timeout: float = LEGACY_FLOW_TIMEOUT,
                 max_packets: int | None = None):
        self.flow_timeout = flow_timeout
        self.max_packets = max_packets
        self.stats = {
            "format": None, "linktype": None,
            "packets_read": 0, "packets_used": 0,
            "dropped": {}, "completed": False, "error": None,
            "hit_max_packets": False,
        }

    def _drop(self, reason):
        d = self.stats["dropped"]
        d[reason] = d.get(reason, 0) + 1

    def rows(self, pcap_file: str):
        st = self.stats
        flow_timeout = self.flow_timeout
        flows: dict[tuple, FlowRecord] = {}
        pending: list = []
        pkt_count = 0
        used = 0
        maxp = self.max_packets
        try:
            with open(pcap_file, "rb") as f:
                try:
                    pcap = dpkt.pcap.Reader(f)
                    linktype = pcap.datalink()
                    st["format"] = "pcap"
                except Exception:
                    f.seek(0)
                    pcap = dpkt.pcapng.Reader(f)
                    try:
                        linktype = pcap.datalink()
                    except Exception:
                        linktype = 1
                    st["format"] = "pcapng"
                st["linktype"] = linktype

                for timestamp, buf in pcap:
                    pkt_count += 1
                    if pkt_count % LEGACY_FLUSH_INTERVAL == 0:
                        expired = [k for k, fl in flows.items()
                                   if (timestamp - fl.last_seen) > flow_timeout]
                        for k in expired:
                            pending.append((flows.pop(k), "idle"))
                        for item in pending:
                            yield item
                        pending.clear()

                    ip = extraer_ip_packet(buf, linktype)
                    if ip is None:
                        self._drop("no_ip_o_no_decodificable")
                    else:
                        try:
                            src_ip = inet_to_str(ip.src)
                            dst_ip = inet_to_str(ip.dst)
                            protocol = ip.p
                            ip_hdr = ip.hl * 4 if hasattr(ip, "hl") else 40
                            src_port = dst_port = 0
                            flags_raw = 0
                            tcp_win = None
                            t_hdr = 0
                            payload_len = 0
                            data = ip.data
                            if isinstance(data, dpkt.tcp.TCP):
                                src_port = data.sport
                                dst_port = data.dport
                                t_hdr = data.off * 4 if hasattr(data, "off") else 20
                                payload_len = len(data.data) if hasattr(data, "data") else 0
                                tcp_win = data.win
                                flags_raw = data.flags
                            elif isinstance(data, dpkt.udp.UDP):
                                src_port = data.sport
                                dst_port = data.dport
                                t_hdr = 8
                                payload_len = len(data.data) if hasattr(data, "data") else 0

                            hdr_total = ip_hdr + t_hdr
                            pkt_len = len(buf)
                            fwd_key = (src_ip, src_port, dst_ip, dst_port, protocol)
                            bwd_key = (dst_ip, dst_port, src_ip, src_port, protocol)

                            flow = flows.get(fwd_key)
                            if flow is not None:
                                if (timestamp - flow.last_seen) > flow_timeout:
                                    pending.append((flows.pop(fwd_key), "idle"))
                                    flow = FlowRecord(src_ip, dst_ip, src_port, dst_port, protocol, timestamp)
                                    flows[fwd_key] = flow
                                flow.add_fwd(timestamp, pkt_len, hdr_total, flags_raw, tcp_win, payload_len)
                            else:
                                flow = flows.get(bwd_key)
                                if flow is not None:
                                    if (timestamp - flow.last_seen) > flow_timeout:
                                        pending.append((flows.pop(bwd_key), "idle"))
                                        flow = FlowRecord(src_ip, dst_ip, src_port, dst_port, protocol, timestamp)
                                        flows[fwd_key] = flow
                                        flow.add_fwd(timestamp, pkt_len, hdr_total, flags_raw, tcp_win, payload_len)
                                    else:
                                        flow.add_bwd(timestamp, pkt_len, hdr_total, flags_raw, tcp_win)
                                else:
                                    flow = FlowRecord(src_ip, dst_ip, src_port, dst_port, protocol, timestamp)
                                    flow.add_fwd(timestamp, pkt_len, hdr_total, flags_raw, tcp_win, payload_len)
                                    flows[fwd_key] = flow
                            used += 1
                        except (AttributeError, struct.error, ValueError):
                            self._drop("error_de_parseo")

                    if maxp is not None and pkt_count >= maxp:
                        st["hit_max_packets"] = True
                        break
            st["completed"] = True
        except Exception as e:  # el original guarda lo acumulado y sigue
            st["error"] = f"{type(e).__name__}: {e}"
        finally:
            st["packets_read"] = pkt_count
            st["packets_used"] = used

        for item in pending:
            yield item
        pending.clear()
        reason = "eof" if st["completed"] and not st["hit_max_packets"] else "cut"
        for fl in flows.values():
            yield (fl, reason)
        flows.clear()

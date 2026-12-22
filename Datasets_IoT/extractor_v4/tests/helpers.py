"""Constructores de PCAP sinteticos (dpkt) y utilidades comunes de las pruebas."""
from __future__ import annotations

import csv
import hashlib
import os
import socket
import struct

import dpkt

T0 = 1_700_000_000  # 2023-11-14T22:13:20Z
MAC_C = b"\x02\x00\x00\x00\x00\x01"
MAC_S = b"\x02\x00\x00\x00\x00\x02"
C, S = "10.0.0.1", "10.0.0.2"
F_FIN, F_SYN, F_RST, F_PSH, F_ACK = 1, 2, 4, 8, 16
MSS = b"\x02\x04\x05\xb4"

PROJECT_RO = os.environ.get("IOT_PCAP_ROOT", "/no-configurado")
GOTHAM = os.path.join(PROJECT_RO, "Validacion GothAM")
HOGAR = os.path.join(PROJECT_RO, "Capturas_IoT_Real")


def ip4(src, dst, proto, data, **kw):
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=data, **kw)
    ip.len = 20 + len(bytes(data))
    return ip


def tcp(src, dst, sport, dport, flags, payload=b"", seq=0, ack=0, win=1000, opts=b""):
    t = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, win=win,
                     data=payload, opts=opts)
    t.off = 5 + len(opts) // 4
    return ip4(src, dst, 6, t)


def udp(src, dst, sport, dport, payload=b""):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = 8 + len(payload)
    return ip4(src, dst, 17, u)


def icmp_echo(src, dst, reply=False, payload=b"x" * 56):
    ic = dpkt.icmp.ICMP(type=0 if reply else 8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=payload))
    return ip4(src, dst, 1, ic)


def udp6(src, dst, sport, dport, payload=b""):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = 8 + len(payload)
    return dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src), dst=socket.inet_pton(socket.AF_INET6, dst),
                        nxt=17, hlim=64, plen=8 + len(payload), data=u)


def eth(ip, smac=MAC_C, dmac=MAC_S):
    et = 0x86DD if isinstance(ip, dpkt.ip6.IP6) else 0x0800
    return bytes(dpkt.ethernet.Ethernet(src=smac, dst=dmac, type=et, data=bytes(ip)))


def sll(ip, smac=MAC_C, outgoing=False):
    et = 0x86DD if isinstance(ip, dpkt.ip6.IP6) else 0x0800
    return struct.pack(">HHH8sH", 4 if outgoing else 0, 1, 6, smac + b"\x00\x00", et) + bytes(ip)


def arp_frame():
    a = dpkt.arp.ARP(sha=MAC_C, spa=socket.inet_aton(C), tha=b"\x00" * 6, tpa=socket.inet_aton(S))
    return bytes(dpkt.ethernet.Ethernet(src=MAC_C, dst=b"\xff" * 6, type=0x0806, data=a))


def write_pcap(path, packets, linktype=1, ng=False):
    """packets: lista de (t_rel_s, bytes). Marca de tiempo = T0 + t_rel."""
    with open(path, "wb") as f:
        w = dpkt.pcapng.Writer(f, linktype=linktype) if ng else dpkt.pcap.Writer(f, linktype=linktype)
        for t, buf in packets:
            us = round(t * 1_000_000)
            w.writepkt(buf, ts=T0 + us // 1_000_000 + (us % 1_000_000) / 1e6)
        w.close() if hasattr(w, "close") else None
    return str(path)


def frame_dir(ip):
    """Devuelve la trama Ethernet con las MAC segun el sentido (cliente -> servidor o al reves)."""
    src = socket.inet_ntoa(ip.src) if isinstance(ip, dpkt.ip.IP) else None
    return eth(ip, MAC_C, MAC_S) if src == C else eth(ip, MAC_S, MAC_C)


def scenario_handshake(base=0.0, sport=40000, isn=1000):
    """SYN, SYN-ACK, ACK, datos, FIN en ambos sentidos y ACK final (11 paquetes)."""
    c = lambda fl, pay=b"", **k: tcp(C, S, sport, 80, fl, pay, **k)
    s = lambda fl, pay=b"", **k: tcp(S, C, 80, sport, fl, pay, **k)
    return [
        (base + 0.000, c(F_SYN, seq=isn, win=64240, opts=MSS)),
        (base + 0.010, s(F_SYN | F_ACK, seq=5000, win=65535, opts=MSS)),
        (base + 0.020, c(F_ACK)),
        (base + 0.030, c(F_PSH | F_ACK, b"a" * 100)),
        (base + 0.050, s(F_ACK)),
        (base + 0.060, s(F_PSH | F_ACK, b"b" * 300)),
        (base + 0.070, s(F_PSH | F_ACK, b"c" * 500)),
        (base + 0.100, c(F_ACK)),
        (base + 0.200, c(F_FIN | F_ACK)),
        (base + 0.210, s(F_FIN | F_ACK)),
        (base + 0.220, c(F_ACK)),
    ]


def as_eth(ips):
    return [(t, frame_dir(ip)) for t, ip in ips]


def as_sll(ips):
    out = []
    for t, ip in ips:
        src = socket.inet_ntoa(ip.src)
        out.append((t, sll(ip, MAC_C if src == C else MAC_S)))
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def v3(pcap, out_dir, **kw):
    """Extrae en modo v3 y devuelve (filas como dicts tipados via CSV, meta)."""
    from extractor_v4.extractor import extract_file
    kw.setdefault("formats", ("csv",))
    meta = extract_file(str(pcap), str(out_dir), **kw)
    return read_csv(meta["outputs"]["csv"]), meta


def legacy(pcap, out_dir, **kw):
    from extractor_v4.extractor import extract_file
    kw.setdefault("formats", ("csv",))
    meta = extract_file(str(pcap), str(out_dir), mode="legacy_v2", **kw)
    return read_csv(meta["outputs"]["csv"]), meta


def num(row, col):
    return float(row[col])

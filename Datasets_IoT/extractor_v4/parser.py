"""Decodificador rapido de cabeceras (enlace, IP, transporte) sin dependencias.

``parse(buf, linktype)`` devuelve una tupla ``Packet`` o una cadena con el
motivo del descarte. No reensambla fragmentos: los marca para que la tabla de
flujos los asocie al flujo del primer fragmento.

Tupla devuelta (indices en las constantes ``P_*``)::

    (ipver, src, dst, proto, sport, dport, l3_hdr, l4_hdr, payload, ip_len,
     tcp_flags, tcp_win, tcp_seq, link_hdr, src_mac, dst_mac, frag, frag_id)

- ``src``/``dst``: bytes crudos de la direccion (4 o 16).
- ``payload``: bytes de datos de transporte segun las longitudes de las
  cabeceras IP (no segun lo capturado), de modo que el relleno de Ethernet y el
  snaplen no lo alteran.
- ``tcp_win``/``tcp_seq``: -1 si no es TCP.
- ``frag``: 0 no fragmentado, 1 primer fragmento, 2 fragmento posterior
  (sin cabecera de transporte: puertos 0 hasta que la tabla los resuelva).
"""
from __future__ import annotations

from struct import unpack_from

(P_IPVER, P_SRC, P_DST, P_PROTO, P_SPORT, P_DPORT, P_L3, P_L4, P_PAYLOAD,
 P_IPLEN, P_FLAGS, P_WIN, P_SEQ, P_LINK, P_SMAC, P_DMAC, P_FRAG, P_FRAGID) = range(18)

LT_NULL = 0
LT_ETHERNET = 1
LT_RAW_BSD = 12
LT_RAW_14 = 14
LT_RAW = 101
LT_LOOP = 108
LT_SLL = 113
LT_IPV4 = 228
LT_IPV6 = 229
LT_SLL2 = 276

DROP_REASONS = {
    "arp": "Trama ARP (sin IP).",
    "non_ip": "Ethertype o protocolo de enlace distinto de IPv4/IPv6 (LLDP, STP, EAPOL...).",
    "unsupported_linktype": "Tipo de enlace no soportado (p. ej. 802.11 o radiotap).",
    "truncated_link": "Trama mas corta que la cabecera de enlace.",
    "truncated_ip": "Cabecera IP incompleta en lo capturado.",
    "bad_ip_version": "El nibble de version no es 4 ni 6.",
    "truncated_l4": "Cabecera de transporte incompleta en lo capturado (snaplen).",
}

_IPV6_EXT = (0, 43, 60)


def parse(buf, linktype):
    n = len(buf)
    smac = dmac = None
    if linktype == 1:
        if n < 14:
            return "truncated_link"
        et = (buf[12] << 8) | buf[13]
        off = 14
        while et == 0x8100 or et == 0x88A8 or et == 0x9100:
            if n < off + 4:
                return "truncated_link"
            et = (buf[off + 2] << 8) | buf[off + 3]
            off += 4
        if et == 0x8864:  # PPPoE sesion
            if n < off + 8:
                return "truncated_link"
            ppp = (buf[off + 6] << 8) | buf[off + 7]
            off += 8
            et = 0x0800 if ppp == 0x0021 else 0x86DD if ppp == 0x0057 else 0
        if et == 0x0800:
            ver = 4
        elif et == 0x86DD:
            ver = 6
        elif et == 0x0806:
            return "arp"
        else:
            return "non_ip"
        dmac = buf[0:6]
        smac = buf[6:12]
    elif linktype == 113:
        if n < 16:
            return "truncated_link"
        et = (buf[14] << 8) | buf[15]
        off = 16
        if et == 0x8100 and n >= 20:
            et = (buf[18] << 8) | buf[19]
            off = 20
        if et == 0x0800:
            ver = 4
        elif et == 0x86DD:
            ver = 6
        elif et == 0x0806:
            return "arp"
        else:
            return "non_ip"
        if buf[4] == 0 and buf[5] == 6:
            smac = buf[6:12]
    elif linktype == 276:
        if n < 20:
            return "truncated_link"
        et = (buf[0] << 8) | buf[1]
        off = 20
        if et == 0x0800:
            ver = 4
        elif et == 0x86DD:
            ver = 6
        elif et == 0x0806:
            return "arp"
        else:
            return "non_ip"
        if buf[11] == 6:
            smac = buf[12:18]
    elif linktype in (101, 12, 14, 228, 229):
        off = 0
        if n < 1:
            return "truncated_ip"
        ver = buf[0] >> 4
    elif linktype == 0 or linktype == 108:
        off = 4
        if n < 5:
            return "truncated_link"
        ver = buf[4] >> 4
    else:
        return "unsupported_linktype"

    frag = 0
    frag_id = 0
    if ver == 4:
        if n < off + 20:
            return "truncated_ip"
        b0 = buf[off]
        if b0 >> 4 != 4:
            return "bad_ip_version"
        l3 = (b0 & 0x0F) * 4
        if l3 < 20:
            return "truncated_ip"
        ip_len = (buf[off + 2] << 8) | buf[off + 3]
        if ip_len < l3:  # 0 con TSO, o corrupto: se usa lo capturado
            ip_len = n - off
        fo = (buf[off + 6] << 8) | buf[off + 7]
        proto = buf[off + 9]
        src = buf[off + 12:off + 16]
        dst = buf[off + 16:off + 20]
        if fo & 0x3FFF:
            frag_id = (buf[off + 4] << 8) | buf[off + 5]
            frag = 2 if (fo & 0x1FFF) else 1
        l4off = off + l3
        l4len = ip_len - l3
    elif ver == 6:
        if n < off + 40:
            return "truncated_ip"
        plen = (buf[off + 4] << 8) | buf[off + 5]
        proto = buf[off + 6]
        src = buf[off + 8:off + 24]
        dst = buf[off + 24:off + 40]
        ip_len = 40 + plen if plen else n - off
        l3 = 40
        l4off = off + 40
        while True:
            if proto in _IPV6_EXT:
                if n < l4off + 2:
                    return "truncated_ip"
                elen = (buf[l4off + 1] + 1) * 8
            elif proto == 44:
                if n < l4off + 8:
                    return "truncated_ip"
                fo = (buf[l4off + 2] << 8) | buf[l4off + 3]
                frag_id = unpack_from(">I", buf, l4off + 4)[0]
                frag = 2 if (fo >> 3) else 1
                elen = 8
            elif proto == 51:
                if n < l4off + 2:
                    return "truncated_ip"
                elen = (buf[l4off + 1] + 2) * 4
            else:
                break
            proto = buf[l4off]
            l3 += elen
            l4off += elen
            if frag == 2:
                break
        l4len = ip_len - l3
        if l4len < 0:
            l4len = 0
    else:
        return "bad_ip_version"

    link = off
    if frag == 2:
        return (ver, src, dst, proto, 0, 0, l3, 0, l4len if l4len > 0 else 0, ip_len,
                0, -1, -1, link, smac, dmac, 2, frag_id)

    avail = n - l4off
    if proto == 6:
        if avail < 20:
            return "truncated_l4"
        sport = (buf[l4off] << 8) | buf[l4off + 1]
        dport = (buf[l4off + 2] << 8) | buf[l4off + 3]
        l4 = (buf[l4off + 12] >> 4) * 4
        if l4 < 20:
            l4 = 20
        pay = l4len - l4
        return (ver, src, dst, 6, sport, dport, l3, l4, pay if pay > 0 else 0, ip_len,
                buf[l4off + 13], (buf[l4off + 14] << 8) | buf[l4off + 15],
                unpack_from(">I", buf, l4off + 4)[0], link, smac, dmac, frag, frag_id)
    if proto == 17:
        if avail < 8:
            return "truncated_l4"
        sport = (buf[l4off] << 8) | buf[l4off + 1]
        dport = (buf[l4off + 2] << 8) | buf[l4off + 3]
        pay = l4len - 8
        return (ver, src, dst, 17, sport, dport, l3, 8, pay if pay > 0 else 0, ip_len,
                0, -1, -1, link, smac, dmac, frag, frag_id)
    if proto == 1 or proto == 58:
        l4 = 8 if l4len >= 8 else (l4len if l4len > 0 else 0)
        return (ver, src, dst, proto, 0, 0, l3, l4, l4len - l4 if l4len > l4 else 0, ip_len,
                0, -1, -1, link, smac, dmac, frag, frag_id)
    if proto == 132:
        if avail < 12:
            return "truncated_l4"
        sport = (buf[l4off] << 8) | buf[l4off + 1]
        dport = (buf[l4off + 2] << 8) | buf[l4off + 3]
        pay = l4len - 12
        return (ver, src, dst, 132, sport, dport, l3, 12, pay if pay > 0 else 0, ip_len,
                0, -1, -1, link, smac, dmac, frag, frag_id)
    return (ver, src, dst, proto, 0, 0, l3, 0, l4len if l4len > 0 else 0, ip_len,
            0, -1, -1, link, smac, dmac, frag, frag_id)


def shard_of(buf, linktype, nshards):
    """Particion barata por par de IP (simetrica) para el paralelismo interno.
    Devuelve -1 si el paquete no es IP reconocible (lo atiende el fragmento 0)."""
    if linktype == 1 and len(buf) >= 34 and buf[12] == 0x08 and buf[13] == 0x00:
        return (((int.from_bytes(buf[26:30], "big") ^ int.from_bytes(buf[30:34], "big"))
                 * 2654435761) >> 12) % nshards
    p = parse(buf, linktype)
    if p.__class__ is str:
        return -1
    return (((int.from_bytes(p[1], "big") ^ int.from_bytes(p[2], "big")) * 2654435761) >> 12) % nshards

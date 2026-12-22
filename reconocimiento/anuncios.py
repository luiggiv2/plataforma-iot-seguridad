"""Lee los mensajes con los que los aparatos se anuncian: ARP, DHCP, mDNS y SSDP.

Solo escucha: no envía nada a la red ni prueba puertos. Del resto del tráfico no mira
nada. Solo usa la biblioteca estándar.
"""
from __future__ import annotations

import ipaddress
import struct

MAX_TEXTO = 200


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _ip(b: bytes) -> str | None:
    ip = ipaddress.IPv4Address(b)
    return None if ip.is_unspecified or ip.is_multicast or ip.is_loopback or int(ip) == 0xFFFFFFFF else str(ip)


def _texto(b: bytes) -> str:
    return "".join(c for c in b.decode("utf-8", "replace") if c.isprintable())[:MAX_TEXTO].strip()


def leer(linktype: int, buf: bytes) -> dict | None:
    """Pistas de un paquete Ethernet, o None si no es un anuncio o está mal formado."""
    if linktype != 1:
        return None
    try:
        return _leer(buf)
    except (IndexError, struct.error, ValueError):
        return None


def _leer(buf: bytes) -> dict | None:
    origen, tipo, i = buf[6:12], struct.unpack_from(">H", buf, 12)[0], 14
    while tipo in (0x8100, 0x88A8):
        tipo, i = struct.unpack_from(">H", buf, i + 2)[0], i + 4
    if tipo == 0x0806:
        if len(buf) < i + 28 or buf[i:i + 6] != b"\x00\x01\x08\x00\x06\x04":
            return None
        return _pista(buf[i + 8:i + 14], _ip(buf[i + 14:i + 18]))
    if tipo == 0x0800:
        if buf[i] >> 4 != 4 or buf[i + 9] != 17 or struct.unpack_from(">H", buf, i + 6)[0] & 0x1FFF:
            return None
        ip, u = _ip(buf[i + 12:i + 16]), i + (buf[i] & 15) * 4
    elif tipo == 0x86DD:
        if buf[i + 6] != 17:
            return None
        ip, u = None, i + 40     # la plataforma identifica por MAC e IPv4
    else:
        return None
    sport, dport, largo = struct.unpack_from(">HHH", buf, u)
    datos = buf[u + 8:u + max(largo, 8)]
    if {sport, dport} == {67, 68}:
        return _dhcp(datos)
    if sport == 5353:
        return _mdns(origen, ip, datos)
    if 1900 in (sport, dport):
        return _ssdp(origen, ip, datos)
    return None


def _pista(mac: bytes, ip: str | None, **mas) -> dict | None:
    if len(mac) != 6 or mac[0] & 1 or not any(mac):
        return None
    return {"mac": _mac(mac), **({"ip": ip} if ip else {}), **{k: v for k, v in mas.items() if v}}


def _dhcp(d: bytes) -> dict | None:
    if len(d) < 240 or d[236:240] != b"\x63\x82\x53\x63":
        return None
    op, i = {}, 240
    while i < len(d) and d[i] != 255:
        if d[i] == 0:
            i += 1
            continue
        op[d[i]] = d[i + 2:i + 2 + d[i + 1]]
        i += 2 + d[i + 1]
    tipo = op.get(53, b"\0")[0]
    if d[0] == 2:       # respuesta del router: la IP que concede
        return _pista(d[28:34], _ip(d[16:20])) if tipo == 5 else None
    return _pista(d[28:34], None, hostname=_texto(op.get(12, b"")), dhcp_vendor=_texto(op.get(60, b"")))


def _nombre(d: bytes, i: int) -> tuple[list[bytes], int]:
    partes, fin, saltos = [], None, 0
    while d[i]:
        if d[i] & 0xC0 == 0xC0:
            saltos += 1
            if saltos > 20:
                raise ValueError("nombre en bucle")
            fin = fin or i + 2
            i = struct.unpack_from(">H", d, i)[0] & 0x3FFF
            continue
        partes.append(d[i + 1:i + 1 + d[i]])
        i += 1 + d[i]
    return partes, fin or i + 1


def _mdns(mac: bytes, ip: str | None, d: bytes) -> dict | None:
    _, banderas, preguntas, *cuantos = struct.unpack_from(">HHHHHH", d)
    if not banderas & 0x8000:
        return _pista(mac, ip)      # pregunta por otros: de este aparato solo dice que está
    i = 12
    for _ in range(preguntas):
        i = _nombre(d, i)[1] + 4
    servicios, txt, host = set(), {}, None
    for _ in range(min(sum(cuantos), 200)):
        nombre, i = _nombre(d, i)
        tipo, _clase, _ttl, largo = struct.unpack_from(">HHIH", d, i)
        i += 10
        if i + largo > len(d):
            break
        servicio = b".".join(x for x in nombre if x.startswith(b"_")).removeprefix(b"_services.").decode("ascii", "replace")
        if tipo in (12, 16, 33) and servicio and not servicio.startswith("_dns-sd"):
            servicios.add(servicio[:100])
        if tipo == 16:
            j = i
            while j < i + largo:
                clave, igual, valor = d[j + 1:j + 1 + d[j]].partition(b"=")
                if igual and len(txt) < 50:
                    txt[_texto(clave).lower()] = _texto(valor)
                j += 1 + d[j]
        elif tipo == 1 and nombre:
            host = _texto(nombre[0])
        i += largo
    return _pista(mac, ip, hostname=host, services=sorted(servicios)[:50], txt=txt)


def _ssdp(mac: bytes, ip: str | None, d: bytes) -> dict | None:
    primera, _, resto = d.decode("latin-1").partition("\r\n")
    cab = {k.strip().upper(): v.strip() for k, _, v in (x.partition(":") for x in resto.split("\r\n"))}
    if not (primera.startswith("NOTIFY") or primera.startswith("HTTP/1.1 200")):
        return _pista(mac, ip)
    return _pista(mac, ip, ssdp_server=cab.get("SERVER", "")[:MAX_TEXTO],
                  ssdp_type=(cab.get("NT") or cab.get("ST") or "")[:MAX_TEXTO])


class Inventario:
    """Junta las pistas de cada aparato y dice cuáles tienen algo nuevo."""

    def __init__(self, repetir_s: float = 300.0, maximo: int = 1000):
        self.aparatos: dict[str, dict] = {}
        self.enviado: dict[str, float] = {}
        self.pendientes: set[str] = set()
        self.repetir_s, self.maximo = repetir_s, maximo

    def anotar(self, p: dict | None, ahora: float) -> None:
        if not p or (p["mac"] not in self.aparatos and len(self.aparatos) >= self.maximo):
            return
        a = self.aparatos.setdefault(p["mac"], {"mac": p["mac"]})
        antes = {**a}
        for k, v in p.items():
            if k == "services":
                v = sorted({*a.get(k, []), *v})[:100]
            elif k == "txt":
                v = dict(list({**a.get(k, {}), **v}.items())[:100])
            elif k == "ssdp_type" and "InternetGatewayDevice" in a.get(k, ""):
                continue        # el router anuncia varios tipos: este es el que lo identifica
            a[k] = v
        if a != antes or ahora - self.enviado.get(p["mac"], float("-inf")) > self.repetir_s:
            self.pendientes.add(p["mac"])

    def tomar(self) -> list[dict]:
        return [self.aparatos[m] for m in sorted(self.pendientes)][:200]

    def entregados(self, lote: list[dict], ahora: float) -> None:
        for a in lote:
            self.pendientes.discard(a["mac"])
            self.enviado[a["mac"]] = ahora

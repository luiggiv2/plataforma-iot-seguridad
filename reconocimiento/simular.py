#!/usr/bin/env python3
"""Simula cuatro aparatos que se conectan a la red, para probar el reconocimiento.

    python simular.py                # aparecen uno a uno
    python simular.py --desconocido  # añade un quinto que no se puede identificar
    python simular.py --borrar       # los quita de la plataforma

Fabrica los mismos mensajes de red que emiten los aparatos (DHCP, ARP, mDNS y SSDP) y
los pasa por el lector que usa `escuchar.py`, así que se prueba el recorrido entero:
lectura, identificación, inventario y búsqueda de fallas en NVD. No envía nada a la red.

Los aparatos son inventados: usan direcciones reservadas para documentación
(192.0.2.x) y quedan marcados como «Simulado». Las fallas que se les asocian son reales.
"""
from __future__ import annotations

import argparse
import io
import socket
import struct
import sys
import time

from anuncios import Inventario
from escuchar import Plataforma, clave_captura, leer_captura

TODOS = b"\xff" * 6
MAC_ROUTER = bytes.fromhex("020000000001")
ROUTER = "192.0.2.1"


# ── fabricar paquetes ────────────────────────────────────────────────────────

def _mac(m: str) -> bytes:
    return bytes.fromhex(m.replace(":", ""))


def eth(origen: bytes, destino: bytes, tipo: int, datos: bytes) -> bytes:
    return destino + origen + struct.pack(">H", tipo) + datos


def udp(mac: bytes, src: str, dst: str, sport: int, dport: int, datos: bytes, destino: bytes = TODOS) -> bytes:
    u = struct.pack(">HHHH", sport, dport, 8 + len(datos), 0) + datos
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return eth(mac, destino, 0x0800, ip + u)


def arp(mac: bytes, ip: str) -> bytes:
    a = b"\x00\x01\x08\x00\x06\x04\x00\x01" + mac + socket.inet_aton(ip) + b"\0" * 6 + socket.inet_aton(ROUTER)
    return eth(mac, TODOS, 0x0806, a)


def dhcp(mac: bytes, ip: str, nombre: str, clase: str = "") -> list[bytes]:
    """La petición del aparato y la respuesta del router con la IP concedida."""
    def mensaje(op: int, concedida: str, opciones: bytes) -> bytes:
        return (struct.pack(">BBBBIHH", op, 1, 6, 0, 7, 0, 0) + b"\0" * 4 + socket.inet_aton(concedida) + b"\0" * 8
                + mac + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63" + opciones + b"\xff")
    op = b"\x35\x01\x03" + bytes([12, len(nombre)]) + nombre.encode()
    if clase:
        op += bytes([60, len(clase)]) + clase.encode()
    return [udp(mac, "0.0.0.0", "255.255.255.255", 68, 67, mensaje(1, "0.0.0.0", op)),
            udp(MAC_ROUTER, ROUTER, ip, 67, 68, mensaje(2, ip, b"\x35\x01\x05"), mac)]


def mdns(mac: bytes, ip: str, servicio: str, instancia: str, txt: dict) -> bytes:
    def nombre(*partes: str) -> bytes:
        return b"".join(bytes([len(p.encode())]) + p.encode() for p in partes) + b"\0"

    def registro(n: bytes, tipo: int, datos: bytes) -> bytes:
        return n + struct.pack(">HHIH", tipo, 0x8001, 120, len(datos)) + datos
    s = (*servicio.split("."), "local")
    pares = b"".join(bytes([len(f"{k}={v}")]) + f"{k}={v}".encode() for k, v in txt.items())
    d = (struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
         + registro(nombre(*s), 12, nombre(instancia, *s))
         + registro(nombre(instancia, *s), 16, pares)
         + registro(nombre(instancia, "local"), 1, socket.inet_aton(ip)))
    return udp(mac, ip, "224.0.0.251", 5353, 5353, d, _mac("01:00:5e:00:00:fb"))


def ssdp(mac: bytes, ip: str, servidor: str, tipo: str) -> bytes:
    t = (f"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nLOCATION: http://{ip}:80/description.xml\r\n"
         f"SERVER: {servidor}\r\nNT: {tipo}\r\nNTS: ssdp:alive\r\n\r\n")
    return udp(mac, ip, "239.255.255.250", 1900, 1900, t.encode(), _mac("01:00:5e:7f:ff:fa"))


def captura(paquetes: list[bytes]) -> io.BytesIO:
    b = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, p in enumerate(paquetes):
        b += struct.pack("<IIII", int(time.time()), i, len(p), len(p)) + p
    return io.BytesIO(b)


# ── los aparatos ─────────────────────────────────────────────────────────────

def camara() -> list[bytes]:
    m, ip = _mac("54:a7:03:00:00:01"), "192.0.2.21"
    return [*dhcp(m, ip, "C200_000001"), arp(m, ip)]


def puente() -> list[bytes]:
    m, ip = _mac("ec:b5:fa:00:00:02"), "192.0.2.22"
    return [*dhcp(m, ip, "ecb5fa000002"), arp(m, ip),
            ssdp(m, ip, "Hue/1.0 UPnP/1.0 IpBridge/1.60.0", "upnp:rootdevice"),
            mdns(m, ip, "_hue._tcp", "Hue Bridge - 000002", {"bridgeid": "ecb5fafffe000002", "modelid": "BSB002"})]


def interruptor() -> list[bytes]:
    m, ip = _mac("84:00:ec:00:00:03"), "192.0.2.23"
    return [*dhcp(m, ip, "shellypro4pm-8400ec000003"), arp(m, ip),
            mdns(m, ip, "_shelly._tcp", "shellypro4pm-8400ec000003", {"gen": "2", "app": "Pro4PM", "ver": "0.11.0"})]


def altavoz() -> list[bytes]:
    m, ip = _mac("78:28:ca:00:00:04"), "192.0.2.24"
    return [*dhcp(m, ip, "SonosZP"), arp(m, ip),
            ssdp(m, ip, "Linux UPnP/1.0 Sonos/70.3-35220 (ZPS13)", "urn:schemas-upnp-org:device:ZonePlayer:1")]


def desconocido() -> list[bytes]:
    m, ip = _mac("d4:8a:fc:00:00:05"), "192.0.2.25"
    return [*dhcp(m, ip, "ESP_000005"), arp(m, ip)]


APARATOS = [("una cámara", camara), ("un puente de luces", puente),
            ("un interruptor", interruptor), ("un altavoz", altavoz)]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--pausa", type=float, default=8.0, help="segundos entre un aparato y el siguiente (8)")
    p.add_argument("--desconocido", action="store_true", help="añade uno que no se puede identificar")
    p.add_argument("--borrar", action="store_true", help="quita los aparatos simulados y termina")
    a = p.parse_args()
    plataforma = Plataforma(a.api, clave_captura())
    if a.borrar:
        n = plataforma.borrar_simulados()
        sys.exit("La plataforma no responde. ¿Está en marcha?" if n is None else print(f"Aparatos simulados borrados: {n}"))

    inv = Inventario()
    aparatos = APARATOS + ([("un aparato sin identificar", desconocido)] if a.desconocido else [])
    print("Abre la página «Dispositivos» para verlos aparecer.", flush=True)
    for i, (nombre, fabricar) in enumerate(aparatos):
        if i:
            time.sleep(a.pausa)
        print(f"Se conecta {nombre}...", flush=True)
        leer_captura(captura(fabricar()), inv)
        if not plataforma.enviar(inv, simulado=True):
            sys.exit("La plataforma no responde. ¿Está en marcha?")
    print("Listo. La búsqueda de fallas puede tardar alrededor de un minuto más.\n"
          "Para quitarlos: python simular.py --borrar")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Escucha los anuncios de los aparatos de la casa y los envía a la plataforma.

En vivo (tcpdump lee la red; este programa no necesita permisos de administrador):

    sudo tcpdump -i en0 -U -w - 'arp or port 67 or port 68 or port 5353 or port 1900' \\
      | python escuchar.py

Desde una captura guardada:

    python escuchar.py --pcap captura.pcapng

Necesita la clave de captura, que se crea una vez en backend/ con
`python cuenta.py clave-captura`. En el mismo equipo se lee sola; desde otro, va en la
variable IOT_CLAVE_CAPTURA.
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from pathlib import Path

import requests

from anuncios import Inventario, leer

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "Datasets_IoT"))
from extractor_v4.sources import CaptureFormatError, open_stream  # noqa: E402

REINTENTABLE = {429, 500, 502, 503, 504}


def clave_captura() -> str:
    archivo = RAIZ / "backend" / ".clave_sensor"
    clave = os.environ.get("IOT_CLAVE_CAPTURA", "").strip()
    if not clave and archivo.exists():
        clave = archivo.read_text().strip()
    if not clave:
        sys.exit("Falta la clave de captura. En la carpeta backend, ejecuta: python cuenta.py clave-captura")
    return clave


class Plataforma:
    def __init__(self, api: str, clave: str, sesion: requests.Session | None = None):
        self.url = api.rstrip("/") + "/api"
        self.sesion = sesion or requests.Session()
        self.sesion.headers["X-API-Key"] = clave

    def pedir(self, metodo: str, ruta: str, **kw) -> dict | None:
        """None = fallo pasajero. Si no tiene arreglo reintentando, termina y dice por qué."""
        try:
            r = self.sesion.request(metodo, self.url + ruta, timeout=(5, 30), **kw)
        except (requests.ConnectionError, requests.Timeout):
            return None
        if r.status_code in REINTENTABLE:
            return None
        if r.status_code == 401:
            sys.exit("La plataforma no acepta la clave de captura. Genera otra con: python cuenta.py clave-captura")
        if r.status_code >= 400:
            sys.exit(f"La plataforma rechazó el envío (HTTP {r.status_code}): {r.text[:300]}")
        return r.json()

    def enviar(self, inv: Inventario, simulado: bool = False) -> bool:
        """Envía lo pendiente. False si la plataforma no responde: queda para después."""
        while lote := inv.tomar():
            r = self.pedir("POST", "/devices/discovered", json={"devices": lote, "simulado": simulado})
            if r is None:
                return False
            inv.entregados(lote, time.monotonic())
            for d in r["devices"]:
                if d["nuevo"]:
                    print(f"  Nuevo: {d['name']}" + ("  (buscando fallas conocidas)" if d["buscando"] else ""), flush=True)
        return True

    def borrar_simulados(self) -> int | None:
        r = self.pedir("DELETE", "/devices/simulated")
        return None if r is None else r["borrados"]


def leer_captura(flujo, inv: Inventario) -> None:
    for _ts, linktype, buf, _largo in open_stream(flujo, hash_stream=False):
        inv.anotar(leer(linktype, buf), time.monotonic())


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--pcap", type=Path, help="captura guardada (sin esto, lee la entrada estándar)")
    p.add_argument("--cada", type=float, default=3.0, help="segundos entre envíos (3)")
    a = p.parse_args()
    if not a.pcap and sys.stdin.isatty():
        p.error("falta la captura: usa --pcap, o conecta la salida de tcpdump")
    plataforma, inv = Plataforma(a.api, clave_captura()), Inventario()
    fallo: list[str] = []

    def bombear() -> None:
        try:
            if a.pcap:
                with a.pcap.open("rb") as f:
                    leer_captura(f, inv)
            else:
                leer_captura(sys.stdin.buffer, inv)
        except (CaptureFormatError, OSError) as e:
            fallo.append(f"No se pudo leer la captura: {e}")

    hilo = threading.Thread(target=bombear, daemon=True)
    hilo.start()
    print("Escuchando los anuncios de la red. Ctrl+C para terminar.", flush=True)
    avisado = False
    try:
        while hilo.is_alive():
            hilo.join(a.cada)
            bien = plataforma.enviar(inv)
            if not bien and not avisado:
                print("La plataforma no responde; se seguirá intentando.", file=sys.stderr, flush=True)
            avisado = not bien
        for _ in range(10):
            if plataforma.enviar(inv):
                break
            time.sleep(2)
        else:
            fallo.append("La plataforma no respondió: quedaron aparatos sin enviar.")
    except KeyboardInterrupt:
        pass
    if fallo:
        sys.exit(fallo[0])
    print(f"Terminado: {len(inv.aparatos)} aparatos vistos.")


if __name__ == "__main__":
    main()

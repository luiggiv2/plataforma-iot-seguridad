#!/usr/bin/env python3
"""Simula ataques contra la cámara simulada, para probar las alertas.

    python simular_ataque.py               # tráfico normal, un ataque que se repite y otro distinto
    python simular_ataque.py --repetir     # repite el último, para ver qué pasa tras responder
    python simular_ataque.py --intenso     # lo mismo, pero mucho más fuerte: avisa aunque sea «falsa alarma»
    python simular.py --borrar             # quita los aparatos simulados, sus alertas y su tráfico

Envía a la plataforma características de conexiones ya grabadas (muestras_ataque.json), y
el detector las analiza como si acabaran de ocurrir. No manda nada a la red ni ataca nada.
Las muestras salen de los datos públicos con los que se evaluó el modelo: CICIoT2023 (normal
y saturación) y GothAM (conexiones que el detector marca pero no sabe clasificar).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from anuncios import Inventario
from escuchar import Plataforma, clave_captura, leer_captura
from simular import camara, captura

IP = "192.0.2.21"
CAIDA = "La plataforma no responde. ¿Está en marcha?"


def pedir(p: Plataforma, metodo: str, ruta: str, **kw) -> dict:
    r = p.pedir(metodo, ruta, **kw)
    return sys.exit(CAIDA) if r is None else r


def buscar_camara(p: Plataforma) -> int:
    def buscar():
        return next((d["id"] for d in pedir(p, "GET", "/devices/", params={"limit": 500})["devices"]
                     if d["ip_address"] == IP), None)
    if (n := buscar()) is None:
        inv = Inventario()
        leer_captura(captura(camara()), inv)
        if not p.enviar(inv, simulado=True):
            sys.exit(CAIDA)
        n = buscar()
    return n if n is not None else sys.exit("No se pudo crear la cámara simulada.")


def lote(muestras: dict, tipo: str, veces: int = 1) -> list[dict]:
    """20 conexiones del tipo pedido y 5 normales, como en una red de verdad."""
    filas = muestras[tipo] * veces + (muestras["normal"][:5] if tipo != "normal" else [])
    return [dict(zip(muestras["columnas"], f)) for f in filas]


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--api", default="http://127.0.0.1:8000")
    a.add_argument("--pausa", type=float, default=16.0,
                   help="segundos entre envíos (16; la plataforma junta lo que llega en menos de 15)")
    a.add_argument("--repetir", action="store_true", help="envía solo el último ataque, una vez")
    a.add_argument("--intenso", action="store_true", help="como --repetir, con el triple de conexiones")
    o = a.parse_args()
    p = Plataforma(o.api, clave_captura())
    muestras = json.loads(Path(__file__).with_name("muestras_ataque.json").read_text())
    n = buscar_camara(p)

    pasos = [("Actividad que el detector no sabe clasificar", "raro")]
    if not (o.repetir or o.intenso):
        pasos = [("Tráfico normal", "normal")] + [("Ataque de saturación", "saturacion")] * 3 + pasos
        print(f"Tarda alrededor de {round(o.pausa * (len(pasos) - 1))} segundos. Abre la página «Alertas».", flush=True)
    for i, (nombre, tipo) in enumerate(pasos):
        if i:
            time.sleep(o.pausa)
        r = pedir(p, "POST", "/traffic/analyze-batch", json={
            "flows": lote(muestras, tipo, 3 if o.intenso else 1), "device_id": n, "feature_schema_version": "cicflow_base_v3"})
        s, al = r["summary"], r["alert"]
        if al is None:
            motivo = r["alert_suppressed"] or "sin alerta"
            que = "llegó muy seguido del anterior; espera 15 segundos y repítelo" if "cooldown" in motivo else motivo
        elif al["repeated"]:
            que = f"se suma a la alerta {al['alert_id']} (van {al['occurrences']})"
        else:
            que = f"alerta nueva ({al['alert_id']})"
        print(f"{nombre}: {s['malicious_count']} de {r['total']} conexiones sospechosas → {que}", flush=True)


if __name__ == "__main__":
    main()

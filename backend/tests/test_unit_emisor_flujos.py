"""Emisor de flujos: reintentos, cola acotada y ventana por tiempo."""
import importlib.util
import io
import json
import os
import threading
import time
from argparse import Namespace
from pathlib import Path

import pytest
import requests

RUTA = Path(__file__).resolve().parents[2] / "gotham_integration" / "enviar_flujos_v4.py"
spec = importlib.util.spec_from_file_location("enviar_flujos_v4", RUTA)
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


class Respuesta:
    def __init__(self, codigo=200):
        self.status_code, self.text, self.headers = codigo, "", {}

    def json(self):
        return {"summary": {"malicious_count": 0, "attack_types": {}}}


class Sesion:
    """Devuelve (o lanza) lo que se le indique; después, siempre 200."""

    def __init__(self, *guion):
        self.guion, self.enviados = list(guion), []

    def post(self, url, json, timeout):
        paso = self.guion.pop(0) if self.guion else 200
        if isinstance(paso, Exception):
            raise paso
        if paso == 200:
            self.enviados.append(json["flows"][0]["a"])
        return Respuesta(paso)


@pytest.fixture
def emisor(monkeypatch):
    monkeypatch.setattr(ev, "ESPERA_MIN", 0.01)
    monkeypatch.setattr(ev, "ESPERA_MAX", 0.02)

    def crear(*guion, cola_max=200):
        e = ev.Emisor("http://x", ["a"], cola_max=cola_max)
        e.sesion, e.espera = Sesion(*guion), 0.01
        return e
    return crear


@pytest.mark.parametrize("fallo", [requests.ConnectionError(), requests.Timeout(), 503, 429])
def test_reintenta_sin_perder_ni_desordenar(emisor, fallo):
    e = emisor(fallo, fallo)
    e.enviar([{"a": 1}], None)
    e.enviar([{"a": 2}], None)
    e.cerrar(5)
    assert e.sesion.enviados == [1, 2]
    assert not e.cola and e.descartados == 0


def test_error_del_cliente_no_se_reintenta(emisor):
    e = emisor(422)
    e.enviar([{"a": 1}], None)
    assert not e.cola
    assert e.registros[0]["http"] == 422


def test_cola_llena_descarta_el_mas_antiguo(emisor):
    e = emisor(*[requests.ConnectionError()] * 3, cola_max=2)
    e.proximo_intento = time.monotonic() + 60
    for i in (1, 2, 3):
        e.enviar([{"a": i}], None)
    assert e.descartados == 1
    e.proximo_intento = 0
    e.sesion.guion.clear()
    e.cerrar(5)
    assert e.sesion.enviados == [2, 3]


def test_en_vivo_envia_aunque_no_llegue_mas_trafico(emisor, monkeypatch):
    e = emisor()
    lectura, escritura = os.pipe()
    monkeypatch.setattr(ev.sys, "stdin", os.fdopen(lectura))
    args = Namespace(ventana=0.2, dispositivo=1, incluir_sin_dispositivo=False)
    hilo = threading.Thread(target=ev.enviar_vivo, args=(args, e, {}), daemon=True)
    hilo.start()
    with os.fdopen(escritura, "w") as tubo:
        tubo.write(json.dumps({"a": 7}) + "\n")
        tubo.flush()
        limite = time.monotonic() + 5
        while not e.sesion.enviados and time.monotonic() < limite:
            time.sleep(0.02)
        assert e.sesion.enviados == [7]      # la entrada sigue abierta y callada
    hilo.join(5)
    assert not hilo.is_alive()


def test_en_vivo_omite_una_linea_cortada(emisor, monkeypatch):
    e = emisor()
    monkeypatch.setattr(ev.sys, "stdin", io.StringIO('{"a": 1}\n{"a": 2, "b\n'))
    ev.enviar_vivo(Namespace(ventana=30, dispositivo=1, incluir_sin_dispositivo=False), e, {})
    assert e.sesion.enviados == [1]

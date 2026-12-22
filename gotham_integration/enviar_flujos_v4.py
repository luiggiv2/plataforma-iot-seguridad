#!/usr/bin/env python3
"""
Emisor de referencia de la plataforma con los modelos v4-c.

Toma flujos del extractor v4 (contrato de salida `cicflow_base_v3`, el mismo
que generó los datos de entrenamiento) y los envía a
`POST /api/traffic/analyze-batch` en lotes: un lote = los flujos de UN
dispositivo en una ventana de 30 s (como en la validación del DQN v3 y de la
regla umbral). Cada lote recibe una sola recomendación.

Tres entradas
-------------
1. Archivo ya extraído (Parquet o CSV del extractor v4):
       python enviar_flujos_v4.py --flujos captura.parquet --dispositivo 3
2. PCAP: primero ejecuta el extractor v4 y después envía:
       python enviar_flujos_v4.py --pcap captura.pcapng --mapa 192.168.1.20=3
3. En vivo: lee las líneas JSON del modo `live` del extractor por la entrada
   estándar y envía un lote por dispositivo cada 30 s de reloj:
       sudo tcpdump -i en0 -U -w - \\
         | python -m extractor_v4 live --stdin --jsonl -o /tmp/vivo \\
         | python enviar_flujos_v4.py --vivo --auto-dispositivos

Dispositivo de cada flujo: `--dispositivo N` asigna todos a N; `--mapa IP=N`
(repetible) o `--auto-dispositivos` (las IP registradas en la plataforma)
asignan por IP de origen o, si no coincide, de destino. Los flujos sin
dispositivo se descartan, salvo con `--incluir-sin-dispositivo`, que los envía
sin device_id (se analizan, pero no generan alertas).

Si la API no responde, los lotes quedan en una cola en memoria (hasta
`--cola-max` lotes; al llenarse se descarta el más antiguo y se avisa) y se
reintentan en orden. La plataforma los registra con la hora en que los recibe,
no con la de la captura. Un lote que la API llegó a recibir pero cuya respuesta
se perdió puede quedar registrado dos veces.

Solo se envían las 68 columnas de características, nunca IP, MAC ni puertos.
Al terminar se imprime un resumen con la latencia de la API por lote; con
`--resumen-json` se guarda.

Necesita la clave de captura, que se crea una vez en backend/ con
`python cuenta.py clave-captura`. En el mismo equipo se lee sola; desde otro, va
en la variable IOT_CLAVE_CAPTURA.

Requisitos: requests y pandas (y pyarrow para Parquet). El modo --pcap necesita
además el paquete `Datasets_IoT/extractor_v4` (dpkt).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

import pandas as pd
import requests

SCHEMA = "cicflow_base_v3"
MAX_POR_LOTE = 10_000            # límite del endpoint
COLA_MAX = 200                   # lotes en espera si la API no responde
ESPERA_MIN, ESPERA_MAX = 2.0, 60.0   # segundos entre reintentos (se duplica)
HTTP_REINTENTABLE = {429, 502, 503, 504}
RAIZ = Path(__file__).resolve().parents[1]


# ── contrato ────────────────────────────────────────────────────────────────

def clave_captura() -> str:
    """La clave de `python cuenta.py clave-captura` (variable o archivo del backend)."""
    archivo = RAIZ / "backend" / ".clave_sensor"
    clave = os.environ.get("IOT_CLAVE_CAPTURA", "").strip()
    if not clave and archivo.exists():
        clave = archivo.read_text().strip()
    if not clave:
        sys.exit("Falta la clave de captura. En backend/, ejecuta: python cuenta.py clave-captura\n"
                 "Si la plataforma está en otro equipo, copia la clave en la variable IOT_CLAVE_CAPTURA.")
    return clave


def consultar(sesion: requests.Session, url: str, **kw) -> dict:
    try:
        r = sesion.get(url, timeout=30, **kw)
    except requests.RequestException as e:
        sys.exit(f"La plataforma no responde en {url}: {type(e).__name__}")
    if r.status_code == 401:
        sys.exit("La plataforma no acepta la clave de captura. Genera otra con: python cuenta.py clave-captura")
    r.raise_for_status()
    return r.json()


def columnas_entrada(api: str, sesion: requests.Session) -> list:
    """Las 68 columnas que pide la plataforma (GET /api/traffic/model-info)."""
    info = consultar(sesion, f"{api}/api/traffic/model-info")
    if info.get("input_schema") != SCHEMA:
        sys.exit(f"La plataforma no espera {SCHEMA}: {info.get('input_schema')!r}")
    return list(info["input_features"])


def a_json(v):
    """NaN, infinito o vacío -> null; el resto, float."""
    if v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


# ── dispositivos ────────────────────────────────────────────────────────────

def mapa_dispositivos(args, sesion: requests.Session) -> dict:
    mapa = {}
    for item in args.mapa or []:
        ip, _, dev = item.partition("=")
        mapa[ip.strip()] = int(dev)
    if args.auto_dispositivos:
        for d in consultar(sesion, f"{args.api}/api/devices/", params={"limit": 500}).get("devices", []):
            if d.get("ip_address"):
                mapa.setdefault(d["ip_address"], int(d["id"]))
    return mapa


def dispositivo_de(src, dst, args, mapa):
    if args.dispositivo is not None:
        return args.dispositivo
    if src in mapa:
        return mapa[src]
    if dst in mapa:
        return mapa[dst]
    return None


# ── envío ───────────────────────────────────────────────────────────────────

class Emisor:
    def __init__(self, api: str, columnas: list, generar_alerta: bool = True, cola_max: int = COLA_MAX,
                 sesion: requests.Session | None = None):
        self.url = f"{api}/api/traffic/analyze-batch"
        self.columnas = columnas
        self.generar_alerta = generar_alerta
        self.registros = []
        self.sesion = sesion or requests.Session()
        self.cola = deque()
        self.cola_max = cola_max
        self.descartados = 0
        self.espera = ESPERA_MIN
        self.proximo_intento = 0.0

    def enviar(self, filas: list, device_id, etiqueta: str = "") -> None:
        for i in range(0, len(filas), MAX_POR_LOTE):
            trozo = filas[i:i + MAX_POR_LOTE]
            cuerpo = {
                "flows": [{c: a_json(f.get(c)) for c in self.columnas} for f in trozo],
                "feature_schema_version": SCHEMA,
                "generate_alert": self.generar_alerta,
            }
            if device_id is not None:
                cuerpo["device_id"] = int(device_id)
            if len(self.cola) >= self.cola_max:
                viejo = self.cola.popleft()
                self.descartados += 1
                print(f"  [{viejo[2]}] cola llena: lote descartado", file=sys.stderr)
            self.cola.append((cuerpo, device_id, etiqueta))
        self.despachar()

    def despachar(self) -> None:
        """Envía lo que haya en cola, en orden, hasta vaciarla o hasta el primer fallo."""
        while self.cola and time.monotonic() >= self.proximo_intento:
            if self._publicar(*self.cola[0]):
                self.cola.popleft()
                self.espera = ESPERA_MIN
            else:
                print(f"  API no disponible: {len(self.cola)} lote(s) en espera, "
                      f"reintento en {self.espera:.0f} s", file=sys.stderr)
                self.proximo_intento = time.monotonic() + self.espera
                self.espera = min(self.espera * 2, ESPERA_MAX)

    def cerrar(self, plazo: float) -> None:
        """Insiste hasta `plazo` segundos con lo que siga en cola antes de terminar."""
        fin = time.monotonic() + plazo
        self.despachar()
        while self.cola and time.monotonic() < fin:
            time.sleep(max(0.0, min(self.proximo_intento, fin) - time.monotonic()))
            self.despachar()
        if self.cola:
            print(f"  {len(self.cola)} lote(s) sin enviar: la API no respondió", file=sys.stderr)

    def _publicar(self, cuerpo: dict, device_id, etiqueta: str) -> bool:
        """Un intento. False = fallo pasajero (reintentar); True = lote terminado."""
        n = len(cuerpo["flows"])
        t0 = time.perf_counter()
        try:
            r = self.sesion.post(self.url, json=cuerpo, timeout=(5, 120))
        except (requests.ConnectionError, requests.Timeout):
            return False
        ms = (time.perf_counter() - t0) * 1000
        if r.status_code in HTTP_REINTENTABLE:
            pausa = r.headers.get("Retry-After", "")
            if pausa.isdigit():
                self.espera = min(max(float(pausa), ESPERA_MIN), ESPERA_MAX)
            return False
        if r.status_code != 200:
            print(f"  [{etiqueta}] HTTP {r.status_code}: {r.text[:300]}", file=sys.stderr)
            self.registros.append({"lote": etiqueta, "device_id": device_id, "n": n,
                                   "ms": round(ms, 1), "http": r.status_code})
            return True
        d = r.json()
        rec = d.get("recommendation") or {}
        reg = {
            "lote": etiqueta, "device_id": device_id, "n": n, "ms": round(ms, 1), "http": 200,
            "maliciosos": d["summary"]["malicious_count"],
            "familias": d["summary"]["attack_types"],
            "alerta": (d.get("alert") or {}).get("alert_id"),
            "suprimida": d.get("alert_suppressed"),
            "recomendacion": rec.get("action"),
        }
        self.registros.append(reg)
        marca = "ALERTA" if reg["alerta"] else ("-" if not reg["maliciosos"] else "sin alerta")
        print(f"  [{etiqueta}] disp={device_id} flujos={reg['n']} maliciosos={reg['maliciosos']} "
              f"{marca} recomendacion={reg['recomendacion']} {reg['ms']:.0f} ms")
        return True

    def resumen(self) -> dict:
        ok = [r for r in self.registros if r["http"] == 200]
        ms = sorted(r["ms"] for r in ok)
        pct = (lambda q: ms[min(len(ms) - 1, int(round(q * (len(ms) - 1))))] if ms else None)
        flujos = sum(r["n"] for r in ok)
        return {
            "lotes": len(self.registros), "lotes_ok": len(ok), "flujos": flujos,
            "lotes_descartados": self.descartados, "lotes_sin_enviar": len(self.cola),
            "lotes_con_maliciosos": sum(1 for r in ok if r["maliciosos"]),
            "alertas": sum(1 for r in ok if r["alerta"]),
            "recomendaciones": {a: sum(1 for r in ok if r["recomendacion"] == a)
                                for a in sorted({r["recomendacion"] for r in ok if r["recomendacion"]})},
            "latencia_api_ms": {"p50": pct(0.5), "p95": pct(0.95), "max": ms[-1] if ms else None},
            "ms_por_1000_flujos": round(sum(ms) / flujos * 1000, 1) if flujos else None,
        }


# ── entradas ────────────────────────────────────────────────────────────────

def leer_flujos(path: Path) -> pd.DataFrame:
    if path.suffix == ".parquet":
        return pd.read_parquet(path)
    return pd.read_csv(path, low_memory=False)


def extraer_pcap(pcap: Path, salida: Path) -> Path:
    """Ejecuta el extractor v4 (cicflow_base_v3, parámetros del contrato)."""
    cmd = [sys.executable, "-m", "extractor_v4", "extract", "-i", str(pcap), "-o", str(salida),
           "--format", "parquet", "--no-hash"]
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, cwd=RAIZ / "Datasets_IoT")
    print(f"Extractor v4: {time.perf_counter() - t0:.1f} s")
    return next(salida.glob("*.parquet"))


def enviar_archivo(df: pd.DataFrame, args, emisor: Emisor, mapa: dict, nombre: str) -> None:
    """Ventanas de `--ventana` s desde el primer flujo, por hora de inicio del flujo."""
    df = df.copy()
    df["_disp"] = [dispositivo_de(s, d, args, mapa) for s, d in zip(df["Src IP"], df["Dst IP"])]
    sin = int(df["_disp"].isna().sum())
    if not args.incluir_sin_dispositivo:
        df = df[df["_disp"].notna()]
    if df.empty:
        print(f"{nombre}: ningún flujo con dispositivo asignado ({sin} sin dispositivo)")
        return
    t0 = df["Flow Start Us"].min()
    df["_ventana"] = ((df["Flow Start Us"] - t0) // int(args.ventana * 1_000_000)).astype("int64")
    print(f"{nombre}: {len(df):,} flujos en {df['_ventana'].nunique()} ventanas de {args.ventana:g} s"
          + (f" ({sin} sin dispositivo, descartados)" if sin and not args.incluir_sin_dispositivo else ""))
    for (ventana, disp), g in df.groupby(["_ventana", "_disp"], dropna=False, sort=True):
        disp = None if pd.isna(disp) else int(disp)
        emisor.enviar(g.to_dict(orient="records"), disp, f"{nombre} v{ventana}")
        if len(emisor.cola) >= emisor.cola_max:
            emisor.cerrar(args.plazo_final)   # un archivo puede esperar: no descartar
            if emisor.cola:
                print("  API sin responder: se detiene el envío del archivo", file=sys.stderr)
                return
        if args.pausa:
            time.sleep(args.pausa)


def enviar_vivo(args, emisor: Emisor, mapa: dict) -> None:
    """Agrupa por dispositivo y envía cada `--ventana` s de reloj.

    Un hilo lee la entrada; así la ventana se cierra a su hora aunque no llegue
    tráfico, y la lectura no se detiene mientras se espera a la API.
    """
    lineas = queue.Queue()

    def leer():
        for linea in sys.stdin:
            lineas.put(linea)
        lineas.put(None)

    threading.Thread(target=leer, daemon=True).start()
    pendientes = defaultdict(list)
    limite = time.monotonic() + args.ventana
    n = 0

    def vaciar():
        nonlocal n
        for disp, filas in list(pendientes.items()):
            n += 1
            emisor.enviar(filas, disp, f"vivo {n}")
        pendientes.clear()

    try:
        while True:
            if time.monotonic() >= limite:
                vaciar()
                limite = time.monotonic() + args.ventana
            emisor.despachar()   # reintentos pendientes
            try:
                linea = lineas.get(timeout=min(1.0, max(0.01, limite - time.monotonic())))
            except queue.Empty:
                continue
            if linea is None:
                break
            linea = linea.strip()
            if not linea.startswith("{"):
                continue
            try:
                fila = json.loads(linea)
            except json.JSONDecodeError:
                print("  línea JSON incompleta, omitida", file=sys.stderr)
                continue
            disp = dispositivo_de(fila.get("Src IP"), fila.get("Dst IP"), args, mapa)
            if disp is not None or args.incluir_sin_dispositivo:
                pendientes[disp].append(fila)
    except KeyboardInterrupt:
        pass
    vaciar()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ent = p.add_mutually_exclusive_group(required=True)
    ent.add_argument("--flujos", nargs="+", type=Path, help="Parquet/CSV del extractor v4")
    ent.add_argument("--pcap", type=Path, help="PCAP/PCAPNG: se extrae con el extractor v4")
    ent.add_argument("--vivo", action="store_true", help="JSONL del modo live del extractor por stdin")
    p.add_argument("--api", default="http://127.0.0.1:8000", help="URL base del backend")
    p.add_argument("--dispositivo", type=int, help="device_id para todos los flujos")
    p.add_argument("--mapa", action="append", metavar="IP=ID", help="IP de un dispositivo y su device_id")
    p.add_argument("--auto-dispositivos", action="store_true", help="asignar por las IP registradas en la plataforma")
    p.add_argument("--incluir-sin-dispositivo", action="store_true")
    p.add_argument("--ventana", type=float, default=30.0, help="segundos por lote (30)")
    p.add_argument("--sin-alertas", action="store_true", help="generate_alert=false (solo análisis)")
    p.add_argument("--pausa", type=float, default=0.0, help="segundos entre lotes al reproducir archivos")
    p.add_argument("--cola-max", type=int, default=COLA_MAX, help=f"lotes en espera si la API no responde ({COLA_MAX})")
    p.add_argument("--plazo-final", type=float, default=60.0, help="segundos que insiste al terminar si queda cola (60)")
    p.add_argument("--resumen-json", type=Path)
    args = p.parse_args()
    args.api = args.api.rstrip("/")

    sesion = requests.Session()
    sesion.headers["X-API-Key"] = clave_captura()
    emisor = Emisor(args.api, columnas_entrada(args.api, sesion), generar_alerta=not args.sin_alertas,
                    cola_max=max(1, args.cola_max), sesion=sesion)
    mapa = mapa_dispositivos(args, sesion)
    if args.vivo:
        enviar_vivo(args, emisor, mapa)
    elif args.pcap:
        with tempfile.TemporaryDirectory() as tmp:
            enviar_archivo(leer_flujos(extraer_pcap(args.pcap, Path(tmp))), args, emisor, mapa, args.pcap.stem)
    else:
        for f in args.flujos:
            enviar_archivo(leer_flujos(f), args, emisor, mapa, f.stem)

    emisor.cerrar(args.plazo_final)
    res = emisor.resumen()
    print("\nResumen:", json.dumps(res, ensure_ascii=False))
    if args.resumen_json:
        args.resumen_json.write_text(json.dumps({"resumen": res, "lotes": emisor.registros},
                                                indent=1, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()

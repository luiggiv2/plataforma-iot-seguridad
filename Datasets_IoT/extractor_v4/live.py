"""Modo en vivo (X9): lee un flujo pcap/pcapng de una tuberia o de stdin.

    sudo tcpdump -i wlan0 -U -w - | python -m extractor_v4 live --stdin -o salida/

Un hilo lee y trocea el flujo en paquetes; el hilo principal mantiene la tabla
de flujos y, cada ``emit_interval`` segundos, expira lo que toca y escribe las
filas cerradas (CSV con ``flush`` y, opcionalmente, JSON por linea en stdout).

Reloj: las condiciones de cierre se evaluan con el tiempo de los paquetes. Si
no llegan paquetes, el reloj se estima como ``ultimo paquete + tiempo de pared
transcurrido`` (``clock="wall"``), para que los flujos inactivos salgan aunque
la red este en silencio. Con ``clock="packet"`` solo avanza con los paquetes
(reproduccion determinista de un archivo).
"""
from __future__ import annotations

import os
import queue
import signal
import sys
import threading
import time

from .contract import MODE_V3, columns_for, dtypes_for
from .extractor import _base_meta, peak_rss_mb
from .flow_v3 import FlowConfig, FlowTable
from .parser import parse
from .sources import open_stream
from .writers import RowSink, write_json

_EOF = object()


def run_live(fileobj, out_dir: str, stem: str = "live", cfg: FlowConfig | None = None,
             formats=("csv",), emit_interval: float = 5.0, labeler=None,
             jsonl_stream=None, clock: str = "wall", capture_id: str | None = None,
             max_packets: int | None = None, install_signals: bool = False) -> dict:
    if clock not in ("wall", "packet"):
        raise ValueError("clock debe ser 'wall' o 'packet'")
    cfg = cfg or FlowConfig(scan_interval_s=1.0)
    os.makedirs(out_dir, exist_ok=True)
    out_base = os.path.join(out_dir, stem)
    sink = RowSink(out_base, columns_for(MODE_V3), dtypes_for(MODE_V3), formats,
                   atomic=False, jsonl_stream=jsonl_stream)
    table = FlowTable(cfg, capture_id=capture_id or stem, labeler=labeler)
    reader = open_stream(fileobj)
    reader.max_packets = max_packets
    q: queue.Queue = queue.Queue(maxsize=256)
    stop = threading.Event()
    err: list = []

    def pump():
        batch = []

        def deliver():
            # antes de bloquear en la lectura se entrega lo ya troceado
            nonlocal batch
            if batch:
                q.put(batch)
                batch = []

        reader.before_read = deliver
        try:
            for pkt in reader:
                batch.append(pkt)
                if len(batch) >= 512:
                    deliver()
                if stop.is_set():
                    break
        except Exception as e:  # formato invalido, tuberia rota...
            err.append(f"{type(e).__name__}: {e}")
        finally:
            deliver()
            q.put(_EOF)

    if install_signals:
        def _sig(_n, _f):
            stop.set()
        signal.signal(signal.SIGTERM, _sig)
        signal.signal(signal.SIGINT, _sig)

    th = threading.Thread(target=pump, name="pcap-reader", daemon=True)
    t0 = time.time()
    th.start()
    drops: dict = {}
    add = table.add
    rows = table.rows
    last_pkt_wall = time.monotonic()
    last_emit = last_pkt_wall
    emits = 0
    wait = min(emit_interval, 1.0) if emit_interval > 0 else 1.0
    eof = False
    while not eof and not stop.is_set():
        try:
            batch = q.get(timeout=wait)
        except queue.Empty:
            batch = None
        if batch is _EOF:
            eof = True
        elif batch:
            for ts, lt, buf, _wire in batch:
                p = parse(buf, lt)
                if p.__class__ is str:
                    drops[p] = drops.get(p, 0) + 1
                    continue
                add(ts, p, len(buf))
            last_pkt_wall = time.monotonic()
        noww = time.monotonic()
        if noww - last_emit >= emit_interval or eof:
            if table.now:
                est = table.now
                if clock == "wall":
                    est += int((noww - last_pkt_wall) * 1e6)
                table.expire(est)
            if rows:
                sink.write(rows)
                del rows[:]
                sink.flush()
            last_emit = noww
            emits += 1
    table.flush_all("eof")
    sink.write(rows)
    del rows[:]
    outputs = sink.close()
    el = time.time() - t0
    rs = reader.stats
    meta = _base_meta(None, MODE_V3, dict(cfg.to_dict(), contract_defaults=cfg.is_contract_default(),
                                          emit_interval_s=emit_interval, clock=clock),
                      labeler, max_packets, None,
                      reader._hasher.hexdigest() if reader._hasher is not None else None)
    meta["input"]["path"] = "<stream>"
    meta["input"]["size_bytes"] = rs["bytes_read"]
    meta["input"]["sha256_scope"] = "bytes consumidos del flujo"
    meta["capture"] = {"format": rs["format"], "linktypes": rs["linktypes"],
                       "truncated_tail_bytes": rs["truncated_tail_bytes"],
                       "reader_error": err[0] if err else None,
                       "stopped_by_signal": stop.is_set()}
    npk = rs["packets_read"] or (table.packets + sum(drops.values()))
    meta["packets"] = {"read": npk, "used": table.packets, "dropped": dict(sorted(drops.items())),
                       "dropped_total": sum(drops.values())}
    meta["flows"] = {"emitted": table.flows_emitted,
                     "close_reasons": dict(sorted(table.close_reasons.items())), **table.counters}
    meta["outputs"] = {k: os.path.abspath(v) for k, v in outputs.items()}
    meta["performance"] = {"seconds_total": round(el, 3), "emit_cycles": emits,
                           "packets_per_s": round(npk / el, 1) if el > 0 else None,
                           "peak_rss_mb": round(peak_rss_mb(), 1)}
    side = out_base + ".meta.json"
    write_json(side, meta)
    meta["sidecar"] = os.path.abspath(side)
    return meta

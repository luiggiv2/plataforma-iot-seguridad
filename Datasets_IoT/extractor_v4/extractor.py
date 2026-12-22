"""Orquestacion: de una captura (archivo o flujo) a CSV/Parquet + JSON lateral."""
from __future__ import annotations

import os
import resource
import shutil
import sys
import time
from datetime import datetime, timezone

from . import EXTRACTOR_NAME, EXTRACTOR_VERSION
from .contract import (CONTRACT_LEGACY, CONTRACT_V3, CONTRACT_V3_VERSION, LEGACY_COLUMNS,
                       MODE_LEGACY, MODE_V3, columns_for, dtypes_for)
from .contract import V3_NAMES
from .flow_v3 import FlowConfig, FlowTable

IDX_REASON = V3_NAMES.index("Close Reason")
from .legacy import LEGACY_FLOW_TIMEOUT, LegacyExtractor, flow_to_row
from .parser import parse, shard_of
from .sources import open_capture, sha256_file
from .writers import RowSink, write_json

WRITE_BATCH = 20_000


def peak_rss_mb() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r / (1024 * 1024) if sys.platform == "darwin" else r / 1024


def stem_of(path: str) -> str:
    b = os.path.basename(path)
    for ext in (".pcapng", ".pcap", ".cap"):
        if b.lower().endswith(ext):
            return b[: -len(ext)]
    return os.path.splitext(b)[0]


def _guard_paths(pcap: str, out_base: str) -> None:
    """La salida nunca puede coincidir con la entrada."""
    src = os.path.realpath(pcap)
    for ext in ("csv", "parquet", "meta.json"):
        if os.path.realpath(f"{out_base}.{ext}") == src:
            raise ValueError("la ruta de salida coincide con la entrada")


def run_v3_packets(reader, table: FlowTable, sink: RowSink | None, drops: dict,
                   shard: tuple[int, int] | None = None, max_flows: int | None = None) -> bool:
    """Bucle central del modo v3. Devuelve True si se corto por cuota de flujos."""
    add = table.add
    rows = table.rows
    me, nsh = shard if shard else (0, 0)
    cut = False
    for ts, lt, buf, _wire in reader:
        if nsh:
            s = shard_of(buf, lt, nsh)
            if s != me and not (s == -1 and me == 0):
                continue
        p = parse(buf, lt)
        if p.__class__ is str:
            drops[p] = drops.get(p, 0) + 1
            continue
        add(ts, p, len(buf))
        if max_flows is not None and table.flows_emitted >= max_flows:
            # un barrido puede cerrar muchos flujos de golpe: se recorta a la cuota exacta
            excess = table.flows_emitted - max_flows
            if excess > 0:
                del rows[len(rows) - excess:]
                table.trimmed_over_quota = excess
            cut = True
            break
        if len(rows) >= WRITE_BATCH and sink is not None:
            sink.write(rows)
            del rows[:]
    return cut


def _base_meta(pcap, mode, params, labeler, max_packets, max_flows, sha):
    return {
        "extractor": EXTRACTOR_NAME,
        "extractor_version": EXTRACTOR_VERSION,
        "mode": mode,
        "contract": CONTRACT_V3 if mode == MODE_V3 else CONTRACT_LEGACY,
        "contract_version": CONTRACT_V3_VERSION if mode == MODE_V3 else "2 (pcap_to_cicflowmeter2.py)",
        "input": {
            "path": os.path.abspath(pcap) if pcap else None,
            "size_bytes": os.path.getsize(pcap) if pcap else None,
            "sha256": sha,
        },
        "params": params,
        "max_packets": max_packets,
        "max_flows": max_flows,
        "labeling": labeler.describe() if hasattr(labeler, "describe") else (
            {"type": "hook", "repr": repr(labeler)} if labeler is not None else None),
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def extract_file(pcap: str, out_dir: str, mode: str = MODE_V3, cfg: FlowConfig | None = None,
                 formats=("csv", "parquet"), labeler=None, max_packets: int | None = None,
                 max_flows: int | None = None, capture_id: str | None = None,
                 out_stem: str | None = None, workers: int = 1, hash_input: bool = True,
                 legacy_timeout: float = LEGACY_FLOW_TIMEOUT, shard=None, quiet: bool = True,
                 keep_cut: bool = True) -> dict:
    """Convierte un PCAP/PCAPNG. Devuelve el diccionario del JSON lateral.

    La entrada se abre siempre en solo lectura y nunca se borra ni se mueve.
    """
    if not os.path.isfile(pcap):
        raise FileNotFoundError(pcap)
    stem = out_stem or stem_of(pcap)
    out_base = os.path.join(out_dir, stem)
    _guard_paths(pcap, out_base)
    os.makedirs(out_dir, exist_ok=True)
    capture_id = capture_id if capture_id is not None else stem_of(pcap)
    cfg = cfg or FlowConfig()
    t0 = time.time()

    if mode == MODE_V3 and workers > 1 and shard is None:
        from .parallel import extract_file_parallel
        return extract_file_parallel(pcap, out_dir, cfg, formats, labeler, max_packets,
                                     capture_id, stem, workers, hash_input)

    sha = sha256_file(pcap) if hash_input else None
    t_hash = time.time() - t0
    t1 = time.time()

    if mode == MODE_V3:
        cols = columns_for(MODE_V3)
        sink = RowSink(out_base, cols, dtypes_for(MODE_V3), formats)
        table = FlowTable(cfg, capture_id=capture_id, labeler=labeler)
        drops: dict = {}
        reader, f = open_capture(pcap, max_packets=max_packets)
        try:
            cut = run_v3_packets(reader, table, sink, drops, shard=shard, max_flows=max_flows)
        finally:
            f.close()
        partial = cut or reader.stats["hit_max_packets"]
        sink.write(table.rows)
        del table.rows[:]
        open_at_end = len(table.flows)
        table.flush_all("cut" if partial else "eof")
        if partial and not keep_cut:
            # flujos aun abiertos al cortar: estan truncados y no se escriben
            n_term = sum(1 for r in table.rows if r[IDX_REASON] != "cut")
            table.rows[:] = [r for r in table.rows if r[IDX_REASON] != "cut"]
            discarded_cut = open_at_end - n_term
        else:
            discarded_cut = 0
        sink.write(table.rows)
        del table.rows[:]
        outputs = sink.close()
        rs = reader.stats
        meta = _base_meta(pcap, mode, dict(cfg.to_dict(), contract_defaults=cfg.is_contract_default()),
                          labeler, max_packets, max_flows, sha)
        meta["capture"] = {"format": rs["format"], "linktypes": rs["linktypes"],
                           "bytes_read": rs["bytes_read"],
                           "truncated_tail_bytes": rs["truncated_tail_bytes"],
                           "blocks_skipped": rs["blocks_skipped"],
                           "packets_without_timestamp": rs["packets_without_timestamp"],
                           "read_whole_file": not partial}
        meta["packets"] = {"read": rs["packets_read"], "used": table.packets,
                           "dropped": dict(sorted(drops.items())),
                           "dropped_total": sum(drops.values())}
        if shard:
            meta["shard"] = list(shard)
        trimmed = getattr(table, "trimmed_over_quota", 0)
        meta["flows"] = {"emitted": sink.rows_written,
                         "closed_before_trim": table.flows_emitted,
                         "trimmed_over_quota": trimmed,
                         "cut_flows_discarded": discarded_cut,
                         "close_reasons": dict(sorted(table.close_reasons.items())),
                         **table.counters}
        if trimmed or discarded_cut:
            meta["flows"]["note"] = ("close_reasons y los contadores cuentan todos los flujos cerrados, "
                                     "incluidos los recortados por cuota y los 'cut' descartados")
        npk = rs["packets_read"]
    elif mode == MODE_LEGACY:
        if workers > 1:
            raise ValueError("legacy_v2 no admite --workers > 1 (reproduce el orden del original)")
        cols = list(LEGACY_COLUMNS) + (["Detailed_Label"] if labeler is not None else [])
        sink = RowSink(out_base, cols, dtypes_for(MODE_LEGACY), formats)
        ex = LegacyExtractor(flow_timeout=legacy_timeout, max_packets=max_packets)
        buf_rows = []
        n = 0
        for fl, _reason in ex.rows(pcap):
            row = flow_to_row(fl)
            if row is None:
                continue
            if labeler is not None:
                lab = labeler(row, fl.start_time) or ("", "")
                row[-1] = lab[0]
                row.append(lab[1])
            buf_rows.append(row)
            n += 1
            if len(buf_rows) >= WRITE_BATCH:
                sink.write(buf_rows)
                buf_rows = []
            if max_flows is not None and n >= max_flows:
                ex.stats["hit_max_flows"] = True
                break
        sink.write(buf_rows)
        outputs = sink.close()
        st = ex.stats
        meta = _base_meta(pcap, mode, {"flow_timeout_s": legacy_timeout, "activity_timeout_s": 5.0,
                                       "ddof": 0, "flush_interval_packets": 70_000},
                          labeler, max_packets, max_flows, sha)
        meta["capture"] = {"format": st["format"], "linktypes": {str(st["linktype"]): st["packets_read"]},
                           "read_whole_file": st["completed"] and not st["hit_max_packets"]
                           and not st.get("hit_max_flows", False),
                           "reader_error": st["error"]}
        meta["packets"] = {"read": st["packets_read"], "used": st["packets_used"],
                           "dropped": dict(sorted(st["dropped"].items())),
                           "dropped_total": sum(st["dropped"].values())}
        meta["flows"] = {"emitted": n}
        npk = st["packets_read"]
    else:
        raise ValueError(f"modo desconocido: {mode}")

    el = time.time() - t1
    meta["outputs"] = {k: os.path.abspath(v) for k, v in outputs.items()}
    meta["performance"] = {"seconds_extract": round(el, 3), "seconds_hash": round(t_hash, 3),
                           "packets_per_s": round(npk / el, 1) if el > 0 else None,
                           "peak_rss_mb": round(peak_rss_mb(), 1), "workers": 1}
    side = f"{out_base}.meta.json"
    if shard is None:
        write_json(side, meta)
    meta["sidecar"] = os.path.abspath(side)
    if not quiet:
        print(f"[extractor_v4] {os.path.basename(pcap)}: {npk:,} paquetes, "
              f"{meta['flows']['emitted']:,} flujos, {el:.1f} s", file=sys.stderr)
    return meta

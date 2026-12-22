"""Reextraccion dirigida por cuotas, reanudable (F1b).

Recibe un plan (CSV) con una fila por PCAP y procesa solo lo necesario para
llenar las cuotas. Pensado para el disco externo: los PCAP solo se leen.

Columnas del plan (cabecera obligatoria; solo ``pcap`` y ``label`` son
imprescindibles):

- ``pcap``: ruta del PCAP/PCAPNG (absoluta, o relativa a ``--pcap-root``).
- ``dataset``: nombre del dataset (subcarpeta de salida y parte del grupo).
- ``label``, ``detailed_label``: etiqueta por archivo.
- ``rules``: ruta a un JSON de reglas (``RuleLabeler``); si esta, sustituye a
  la etiqueta por archivo para asignar etiquetas, y ``label`` solo define el grupo.
- ``quota``: maximo de flujos cerrados que se quieren de este archivo. Al
  alcanzarlo se deja de leer el PCAP. Vacio = archivo entero.
- ``group``: nombre del grupo de cuota. Por defecto ``dataset|label|detailed_label``.
- ``group_quota``: tope de flujos para todo el grupo. Cuando el grupo esta
  lleno, sus archivos restantes se saltan (``skipped_group_full``).
- ``max_packets``: limite de paquetes leidos de este archivo (tramo).

La cuota es exacta: si un barrido cierra mas flujos de los que faltan, sobran y
se descartan. Los flujos que seguian abiertos al cortar estan truncados y por
defecto no se escriben; con ``keep_cut=True`` (``--keep-cut``) se escriben con
``Close Reason = cut`` y no cuentan para la cuota. Cortar por cuota sesga hacia
los flujos que cierran pronto (los largos quedan fuera); por eso el manifiesto
registra ``read_whole_file`` y los paquetes leidos, y conviene pedir margen.

Estado: ``reextract_state.json`` y ``reextract_manifest.csv`` en la carpeta de
salida, reescritos tras cada archivo. Al relanzar, una fila terminada con los
mismos parametros y cuyas salidas existen no se repite.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import time

from . import EXTRACTOR_VERSION
from .contract import MODE_LEGACY, MODE_V3
from .extractor import extract_file, stem_of
from .flow_v3 import FlowConfig
from .labeling import FileLabeler, RuleLabeler
from .writers import write_json

MANIFEST_COLUMNS = [
    "row", "pcap", "dataset", "group", "label", "detailed_label", "status",
    "quota_effective", "flows_emitted", "flows_counted", "flows_cut", "group_total_after",
    "packets_read", "packets_dropped", "read_whole_file", "sha256", "size_bytes",
    "extractor_version", "contract", "mode", "output_parquet", "output_csv", "sidecar",
    "seconds", "error",
]
DONE = ("done", "done_partial")


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_") or "x"


def _int(v):
    v = (v or "").strip()
    return int(v) if v else None


def read_plan(path: str, pcap_root: str | None = None) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f)):
            r = {k.strip(): (v or "").strip() for k, v in r.items() if k}
            if not r.get("pcap") or r["pcap"].startswith("#"):
                continue
            if not r.get("label"):
                raise ValueError(f"fila {i + 2} del plan: falta 'label'")
            p = r["pcap"]
            if pcap_root and not os.path.isabs(p):
                p = os.path.join(pcap_root, p)
            ds = r.get("dataset") or "sin_dataset"
            det = r.get("detailed_label") or r["label"]
            rows.append({
                "row": len(rows), "pcap": os.path.abspath(os.path.expanduser(p)), "dataset": ds,
                "label": r["label"], "detailed_label": det,
                "rules": r.get("rules") or None,
                "quota": _int(r.get("quota")), "group_quota": _int(r.get("group_quota")),
                "group": r.get("group") or f"{ds}|{r['label']}|{det}",
                "max_packets": _int(r.get("max_packets")),
            })
    return rows


def _signature(row: dict, mode: str, cfg: FlowConfig, formats, keep_cut: bool = False) -> str:
    blob = json.dumps({"row": {k: row[k] for k in ("pcap", "dataset", "label", "detailed_label",
                                                    "rules", "quota", "group", "group_quota", "max_packets")},
                       "mode": mode, "cfg": cfg.to_dict(), "formats": sorted(formats), "keep_cut": keep_cut,
                       "extractor": EXTRACTOR_VERSION}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def run_plan(plan_path: str, out_dir: str, mode: str = MODE_V3, cfg: FlowConfig | None = None,
             formats=("parquet",), pcap_root: str | None = None, hash_input: bool = True,
             max_files: int | None = None, log=print, keep_cut: bool = False) -> dict:
    cfg = cfg or FlowConfig()
    rows = read_plan(plan_path, pcap_root)
    os.makedirs(out_dir, exist_ok=True)
    state_path = os.path.join(out_dir, "reextract_state.json")
    manifest_path = os.path.join(out_dir, "reextract_manifest.csv")
    state = {}
    if os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as f:
            state = json.load(f).get("rows", {})
    group_tot: dict = {}
    entries: list[dict] = []
    processed = 0
    summary = {"done": 0, "resumed": 0, "skipped_group_full": 0, "missing": 0, "error": 0, "pending": 0}

    def save():
        write_json(state_path, {"plan": os.path.abspath(plan_path), "mode": mode,
                                "extractor_version": EXTRACTOR_VERSION, "rows": state})
        tmp = manifest_path + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS, extrasaction="ignore")
            w.writeheader()
            for e in entries:
                w.writerow(e)
        os.replace(tmp, manifest_path)

    for row in rows:
        sig = _signature(row, mode, cfg, formats, keep_cut)
        key = f"{row['row']}:{sig}"
        g = row["group"]
        have = group_tot.get(g, 0)
        e = {"row": row["row"], "pcap": row["pcap"], "dataset": row["dataset"], "group": g,
             "label": row["label"], "detailed_label": row["detailed_label"], "mode": mode,
             "extractor_version": EXTRACTOR_VERSION}
        prev = state.get(key)
        if prev and prev.get("status") in DONE and all(
                os.path.exists(p) for p in prev.get("outputs", {}).values()):
            e.update(prev["entry"])
            group_tot[g] = have + int(prev["entry"]["flows_counted"])
            e["group_total_after"] = group_tot[g]
            entries.append(e)
            summary["resumed"] += 1
            continue
        gq = row["group_quota"]
        if gq is not None and have >= gq:
            e.update(status="skipped_group_full", group_total_after=have)
            entries.append(e)
            summary["skipped_group_full"] += 1
            continue
        if not os.path.isfile(row["pcap"]):
            e.update(status="missing", error="no existe el PCAP (disco desconectado?)",
                     group_total_after=have)
            entries.append(e)
            summary["missing"] += 1
            continue
        if max_files is not None and processed >= max_files:
            e.update(status="pending", group_total_after=have)
            entries.append(e)
            summary["pending"] += 1
            continue
        quota = row["quota"]
        if gq is not None:
            rem = gq - have
            quota = rem if quota is None else min(quota, rem)
        labeler = (RuleLabeler.from_json(row["rules"], mode) if row["rules"]
                   else FileLabeler(row["label"], row["detailed_label"]))
        stem = f"{stem_of(row['pcap'])}__{_safe(row['detailed_label'])}__r{row['row']:04d}"
        odir = os.path.join(out_dir, _safe(row["dataset"]))
        t0 = time.time()
        try:
            meta = extract_file(row["pcap"], odir, mode, cfg, formats, labeler,
                                max_packets=row["max_packets"], max_flows=quota,
                                capture_id=stem_of(row["pcap"]), out_stem=stem,
                                hash_input=hash_input, keep_cut=keep_cut)
            cutn = 0
            if keep_cut and not meta["capture"]["read_whole_file"] and mode == MODE_V3:
                cutn = meta["flows"].get("close_reasons", {}).get("cut", 0)
            counted = meta["flows"]["emitted"] - cutn
            whole = bool(meta["capture"]["read_whole_file"])
            group_tot[g] = have + counted
            e.update(status="done" if whole else "done_partial", quota_effective=quota,
                     flows_emitted=meta["flows"]["emitted"], flows_counted=counted, flows_cut=cutn,
                     group_total_after=group_tot[g], packets_read=meta["packets"]["read"],
                     packets_dropped=meta["packets"]["dropped_total"], read_whole_file=whole,
                     sha256=meta["input"]["sha256"], size_bytes=meta["input"]["size_bytes"],
                     contract=f"{meta['contract']}@{meta['contract_version']}",
                     output_parquet=meta["outputs"].get("parquet", ""),
                     output_csv=meta["outputs"].get("csv", ""), sidecar=meta["sidecar"],
                     seconds=round(time.time() - t0, 2), error="")
            state[key] = {"status": e["status"], "outputs": meta["outputs"],
                          "entry": {k: e[k] for k in MANIFEST_COLUMNS if k in e and k != "group_total_after"}}
            summary["done"] += 1
            log(f"[reextract] {os.path.basename(row['pcap'])} [{g}]: {counted:,} flujos "
                f"({'archivo entero' if whole else 'corte por cuota/limite'}); grupo = {group_tot[g]:,}")
        except Exception as ex:  # un archivo malo no detiene el lote
            e.update(status="error", error=f"{type(ex).__name__}: {ex}", group_total_after=have,
                     seconds=round(time.time() - t0, 2))
            summary["error"] += 1
            log(f"[reextract] ERROR {row['pcap']}: {e['error']}")
        processed += 1
        entries.append(e)
        save()
    save()
    summary["groups"] = dict(sorted(group_tot.items()))
    summary["manifest"] = os.path.abspath(manifest_path)
    summary["state"] = os.path.abspath(state_path)
    return summary

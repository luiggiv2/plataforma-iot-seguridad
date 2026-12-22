"""Tablas Markdown de una corrida (solo validación), generadas desde sus JSON."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import guard


def f(x, d: int = 4) -> str:
    return "—" if x is None else f"{x:.{d}f}".replace(".", ",")


def ci(c) -> str:
    return "" if not c else f" [{f(c[0], 3)}; {f(c[1], 3)}]"


def run_markdown(run_id: str) -> str:
    odir = guard.OUTPUT_ROOT / "runs" / run_id
    m = json.loads((odir / "metrics_validation.json").read_text())
    o = [f"### Corrida `{run_id}` (validación; test sellado sin leer)", "",
         f"Train: {m['n_train']:,} vectores. Validación: {m['n_validation']:,} vectores. "
         f"Tiempo total {m['resources']['total_seconds']} s, RSS pico {f(m['resources']['rss_peak_gib'], 2)} GiB.".replace(",", ".", 2), "",
         "L1 por dataset:", "",
         "| Regla | Dataset | F1-macro [IC 95 %] | MCC | PR-AUC | ROC-AUC | FPR | FNR | Vectores | Grupos |",
         "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for rule, r in m["l1"].items():
        for d, x in r["by_dataset"].items():
            o.append(f"| {rule} | {d} | {f(x['f1_macro'])}{ci(x.get('ci95', {}).get('f1_macro'))} | {f(x['mcc'])} | {f(x['pr_auc'])} | "
                     f"{f(x['roc_auc'])} | {f(x['fpr'])} | {f(x['fnr'])} | {x['n']} | {x['n_groups']} |")
        dm = r["domain_macro"]
        o.append(f"| {rule} | **domain-macro** | **{f(dm['f1_macro'])}**{ci(dm.get('ci95', {}).get('f1_macro'))} | {f(dm['mcc'])} | {f(dm['pr_auc'])} | "
                 f"{f(dm['roc_auc'])} | {f(dm['fpr'])} | {f(dm['fnr'])} | | |")
        o.append(f"| {rule} | agregado (pooled) | {f(r['pooled']['f1_macro'])} | {f(r['pooled']['mcc'])} | {f(r['pooled'].get('pr_auc'))} | "
                 f"{f(r['pooled'].get('roc_auc'))} | {f(r['pooled']['fpr'])} | {f(r['pooled']['fnr'])} | {r['pooled']['n']} | |")
    for lvl in ("l2_family", "l2_fine"):
        if lvl not in m:
            continue
        o += ["", f"L2, nivel `{lvl.split('_')[1]}` (F1-macro):", "",
              "| Regla | " + " | ".join(m[lvl]["lgb_argmax"]["by_dataset"]) + " | domain-macro [IC 95 %] | pooled | pooled, solo clases multi-fuente |",
              "|---|" + "---:|" * (len(m[lvl]["lgb_argmax"]["by_dataset"]) + 3)]
        for rule, r in m[lvl].items():
            if not isinstance(r, dict) or "domain_macro" not in r:
                continue
            o.append(f"| {rule} | " + " | ".join(f(x["f1_macro"]) for x in r["by_dataset"].values())
                     + f" | {f(r['domain_macro']['f1_macro'])}{ci(r['domain_macro'].get('ci95', {}).get('f1_macro'))} | "
                     f"{f(r['pooled']['f1_macro'])} | {f(r['pooled'].get('f1_macro_subset'))} |")
        pc = m[lvl]["lgb_calibrado_umbrales_oof"]["pooled"]["per_class"]
        o += ["", "| Clase | F1 | Precisión | Recall | Soporte |", "|---|---:|---:|---:|---:|"]
        o += [f"| `{c}` | {f(x['f1'])} | {f(x['precision'])} | {f(x['recall'])} | {int(x['support'])} |" for c, x in pc.items()]
        rj = m[lvl]["rechazo_prob_maxima"]
        o += ["", f"Rechazo por probabilidad máxima < {f(rj['umbral'], 3)}: se rechaza el {f(100 * rj['fraccion_rechazada'], 1)} %; "
                  f"exactitud {f(rj['exactitud_aceptados'], 3)} en aceptados y {f(rj['exactitud_rechazados'], 3)} en rechazados."]
    sp = odir / "sampling_report.json"
    lab = json.loads(sp.read_text()).get("iot23_labels") if sp.exists() else None
    if lab:
        from . import labels
        o += ["", labels.to_markdown(lab).rstrip("\n")]
    p = odir / "provenance_probe.json"
    if p.exists():
        pr = json.loads(p.read_text())
        o += ["", "Sonda de procedencia (exactitud equilibrada en validación; azar = 1/k):", "",
              "| Escenario | Subconjunto | k | Exactitud equilibrada | F1-macro | Características con más ganancia |", "|---|---|---:|---:|---:|---|"]
        for sc, subs in pr["scenarios"].items():
            for sub, r in subs.items():
                if "balanced_accuracy" in r:
                    top = ", ".join(f"`{k}` {f(100 * v, 0)} %" for k, v in r["top_features_gain_share"][:4])
                    o.append(f"| {sc} | {sub} | {len(r['classes'])} | {f(r['balanced_accuracy'])} | {f(r['f1_macro'])} | {top} |")
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    for rid in sys.argv[1:]:
        md = run_markdown(rid)
        guard.safe_write_text(guard.OUTPUT_ROOT / "runs" / rid / "metrics_validation.md", md)
        print(md)

"""
Fuente de etiquetas de IoT-23: `original`, `connlog` o `corrected`.

La caché de filas y `cache_v4/uniq` no se tocan. Con `connlog` o `corrected` se escribe
un almacén de únicos ALTERNATIVO solo para IoT-23,

  cache_v4/uniq_iot23/<label_source>/<source_file>.parquet   (mismo esquema que `uniq`)

uniendo cada fila con la salida de `relabel_iot23` por `obs_hash` y recalculando
`l1`, `l2_family` y `l2_fine` con `taxonomy.map_row` sobre la etiqueta elegida. El
`group_id` no cambia, así que la partición (y el sello del test, que solo depende de
`groups.parquet`) sigue siendo la misma: las etiquetas nuevas se aplican sobre los
mismos grupos.

Bloque de configuración (si falta, el comportamiento es el de siempre):

  "labels": {
    "label_source": "original" | "connlog" | "corrected",
    "iot23_unrelabeled": "exclude" | "original",   # CSV sin salida de reetiquetado
    "iot23_derived_subsets": ["telnet", "malware-capture-35-1-port-23"],
    "iot23_allow_pending": false,                    # true: no abortar si el reetiquetado va a medias
    "iot23_original_files": ["CTU-Honeypot-Capture-4-1"],  # CSV sin reetiquetar aceptados con su etiqueta original
    "iot23_excluded_files": []                       # CSV revisados y descartados (p. ej. needs_review)
  }

Quedan fuera, siempre contados en el informe: los flujos `unmatched` y `conflict`, los
que tras el cambio tienen etiqueta inválida, los subconjuntos derivados y (con
`exclude`) los CSV sin salida de reetiquetado.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pandas as pd

from . import cache, guard, schema, taxonomy, uniq
from .sources import IOT23

LABEL_SOURCES = ("original", "connlog", "corrected")
UNRELABELED_POLICIES = ("exclude", "original")
VARIANT_DIR = "uniq_iot23"
RELABEL_DIR = "relabel_iot23"
MAPPING = ("connlog", "mapping.json")
_COLS = {"connlog": ("label_connlog", "detailed_connlog"),
         "corrected": ("label_corrected", "detailed_corrected")}
DEFAULTS = {"label_source": "original", "iot23_unrelabeled": "exclude",
            "iot23_derived_subsets": [], "iot23_allow_pending": False,
            "iot23_original_files": [], "iot23_excluded_files": []}


class LabelError(RuntimeError):
    pass


def settings(cfg: dict) -> dict:
    st = DEFAULTS | (cfg.get("labels") or {})
    unknown = set(st) - set(DEFAULTS)
    if unknown:
        raise LabelError(f"Claves desconocidas en 'labels': {sorted(unknown)}")
    if st["label_source"] not in LABEL_SOURCES:
        raise LabelError(f"label_source={st['label_source']!r}; use uno de {LABEL_SOURCES}")
    if st["iot23_unrelabeled"] not in UNRELABELED_POLICIES:
        raise LabelError(f"iot23_unrelabeled={st['iot23_unrelabeled']!r}; use uno de {UNRELABELED_POLICIES}")
    st["iot23_derived_subsets"] = sorted(str(x) for x in st["iot23_derived_subsets"])
    st["iot23_original_files"] = sorted(str(x) for x in st["iot23_original_files"])
    st["iot23_excluded_files"] = sorted(str(x) for x in st["iot23_excluded_files"])
    lists = ("iot23_derived_subsets", "iot23_original_files", "iot23_excluded_files")
    for i, a in enumerate(lists):
        for b in lists[i + 1:]:
            both = set(st[a]) & set(st[b])
            if both:
                raise LabelError(f"CSV a la vez en {a} y {b}: {sorted(both)}")
    return st


def is_active(cfg: dict) -> bool:
    st = settings(cfg)
    return IOT23 in cfg.get("sources", [IOT23]) and (
        st["label_source"] != "original" or bool(st["iot23_derived_subsets"]))


def _sig(p: Path) -> dict:
    s = p.stat()
    return {"size": s.st_size, "mtime_ns": s.st_mtime_ns}


def plan(cache_root: Path, st: dict) -> list[dict]:
    """Qué se hace con cada CSV de IoT-23: `relabel`, `original` o `exclude`, y por qué."""
    cache_root = Path(cache_root)
    mp = cache_root.joinpath(*MAPPING)
    mapping = json.loads(mp.read_text()).get("sources", {}) if mp.exists() else {}
    out, pending = [], []
    for up in sorted((cache_root / uniq.UNIQ_DIR / IOT23).glob("[!.]*.parquet")):
        stem = up.stem
        e = {"file": stem, "uniq": str(up)}
        rp = cache_root / RELABEL_DIR / f"{stem}.parquet"
        m = mapping.get(stem)
        if stem in st["iot23_derived_subsets"]:
            e |= {"action": "exclude", "reason": "subconjunto_derivado"}
        elif st["label_source"] == "original":
            e |= {"action": "original", "reason": "label_source=original"}
        elif rp.exists() and rp.with_name(f"{stem}.meta.json").exists():
            e |= {"action": "relabel", "reason": st["label_source"], "relabel": str(rp)}
        elif m is not None and m.get("status") == "derived":
            # derivado según el mapeo pero ausente de la lista: nunca se cuenta dos veces
            e |= {"action": "exclude", "reason": "subconjunto_derivado"}
        elif stem in st["iot23_original_files"]:
            # decisión explícita del autor (2026-11-16): sin reetiquetado fiable, se acepta su etiqueta original
            e |= {"action": "original", "reason": "aceptado_con_etiqueta_original"}
        elif stem in st["iot23_excluded_files"]:
            # revisado y descartado (p. ej. mapeo needs_review sin decisión de aceptarlo)
            e |= {"action": "exclude", "reason": "excluido_tras_revision"}
        else:
            if m is None or m.get("relabel"):
                pending.append(stem)
                why = "reetiquetado_pendiente"
            else:
                why = f"sin_reetiquetado:{m.get('status', 'desconocido')}"
            e |= {"action": "exclude" if st["iot23_unrelabeled"] == "exclude" else "original", "reason": why}
        out.append(e)
    if pending and not st["iot23_allow_pending"]:
        raise LabelError(
            f"El reetiquetado de IoT-23 no ha terminado: {len(pending)} CSV sin salida en "
            f"{cache_root / RELABEL_DIR} y sin descarte en mapping.json ({pending[:4]}…). Termine "
            "`relabel_iot23 map/relabel` o declare labels.iot23_allow_pending=true.")
    return out


def _tax_table(con, rel: str, lab: str, det: str) -> None:
    pairs = con.execute(f"SELECT DISTINCT {lab}, {det} FROM {rel} WHERE match_status = 'matched'").fetchall()
    rows = []
    for a, b in pairs:
        l1, fam, fine = ((taxonomy.L1_INVALID, taxonomy.INVALID, taxonomy.INVALID)
                         if a is None or b is None else taxonomy.map_row(a, b))
        rows.append((a, b, int(l1), fam, fine))
    df = pd.DataFrame(rows, columns=["lab", "det", "l1", "l2_family", "l2_fine"]).astype(
        {"lab": "object", "det": "object", "l2_family": "object", "l2_fine": "object"})
    con.register("tax_df", df)
    con.execute("""CREATE OR REPLACE TEMP TABLE tax AS SELECT CAST(lab AS VARCHAR) AS lab, CAST(det AS VARCHAR) AS det,
                   CAST(l1 AS TINYINT) AS l1, CAST(l2_family AS VARCHAR) AS l2_family,
                   CAST(l2_fine AS VARCHAR) AS l2_fine FROM tax_df""")
    con.unregister("tax_df")


def build_one(con, rows_parquet: Path, relabel_parquet: Path, out: Path, contract: schema.Contract,
              label_source: str) -> dict:
    """Únicos por celda de un CSV de IoT-23 con la etiqueta `label_source`. Solo flujos `matched`."""
    lab, det = _COLS[label_source]
    out = guard.assert_writable(out)
    tmp = guard.assert_writable(out.with_name("." + out.stem + ".tmp.parquet"))
    rmeta = json.loads(Path(relabel_parquet).with_name(Path(relabel_parquet).stem + ".meta.json").read_text())
    rows, rel = f"'{cache._sq(str(rows_parquet))}'", f"'{cache._sq(str(relabel_parquet))}'"
    on = "r.obs_hash = x.obs_hash"
    if not rmeta.get("obs_hash_unique", False):     # ver README.md
        on += " AND r.label_raw IS NOT DISTINCT FROM x.label_orig AND r.detailed_raw IS NOT DISTINCT FROM x.detailed_orig"
    t0 = time.time()
    _tax_table(con, rel, lab, det)
    join = f"""FROM {rows} r
        LEFT JOIN (SELECT obs_hash, label_orig, detailed_orig, match_status, {lab} AS lab, {det} AS det FROM {rel}) x ON {on}
        LEFT JOIN tax t ON x.match_status = 'matched' AND t.lab IS NOT DISTINCT FROM x.lab AND t.det IS NOT DISTINCT FROM x.det"""
    feats = ", ".join(f'any_value(r."{c}") AS "{c}"' for c in contract.stored_features)
    con.execute(f"""COPY (
        SELECT r.dataset, r.source_file, r.group_id, any_value(r.capture_id) AS capture_id,
               t.l1, t.l2_family, t.l2_fine, r.feat_hash,
               count(*)::BIGINT AS n_rows, count(DISTINCT r.obs_hash)::BIGINT AS n_obs, {feats}
        {join} WHERE t.l1 >= 0
        GROUP BY r.dataset, r.source_file, r.group_id, t.l1, t.l2_family, t.l2_fine, r.feat_hash
    ) TO '{cache._sq(str(tmp))}' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 65536)""")
    trans = con.execute(f"""
        SELECT CASE WHEN x.obs_hash IS NULL THEN 'sin_fila_en_reetiquetado'
                    WHEN x.match_status <> 'matched' THEN x.match_status
                    WHEN t.l1 IS NULL OR t.l1 < 0 THEN 'etiqueta_invalida' ELSE 'incluido' END AS status,
               r.l1 AS l1_orig, r.l2_family AS family_orig, t.l1 AS l1_new, t.l2_family AS family_new,
               count(*)::BIGINT AS n_rows
        {join} GROUP BY ALL ORDER BY ALL""").fetchdf()
    n_src = int(con.execute(f"SELECT count(*) FROM {rows}").fetchone()[0])
    n, s, o = con.execute(f"SELECT count(*), sum(n_rows), sum(n_obs) FROM read_parquet('{cache._sq(str(tmp))}')").fetchone()
    inc = int(trans.loc[trans.status == "incluido", "n_rows"].sum())
    if int(trans.n_rows.sum()) != n_src or inc != int(s or 0):
        os.remove(tmp)
        raise LabelError(f"{out.stem}: la unión por obs_hash no conserva las filas "
                         f"({int(trans.n_rows.sum()):,} contadas de {n_src:,}; {inc:,} incluidas frente a {int(s or 0):,}).")
    os.replace(tmp, out)
    trans = trans.astype(object).where(trans.notna(), None)
    return {"file": out.stem, "label_source": label_source, "n_unique_cells": int(n), "n_rows": int(s or 0),
            "n_obs": int(o or 0), "n_rows_csv": n_src, "transitions": trans.to_dict("records"),
            "seconds": round(time.time() - t0, 1)}


def prepare(cfg: dict, cache_root: Path, con, contract: schema.Contract, log=print) -> tuple[str, dict | None]:
    """
    Devuelve la expresión FROM de los únicos que corresponden a `cfg` y el informe de
    etiquetas de IoT-23 (None si la configuración no pide nada nuevo). Construye o
    reutiliza los únicos alternativos; se rehacen si cambia la salida del reetiquetador.
    """
    datasets = cfg["sources"]
    if not is_active(cfg):
        return uniq.sql_source(cache_root, datasets), None
    st = settings(cfg)
    cache_root = Path(cache_root)
    files = plan(cache_root, st)
    vdir = cache_root / VARIANT_DIR / st["label_source"]
    paths, excluded, per_file = [], {}, []

    def add(reason: str, n: int) -> None:
        if n:
            excluded[reason] = excluded.get(reason, 0) + int(n)

    for e in files:
        n_before = int(con.execute(f"SELECT COALESCE(sum(n_rows), 0) FROM '{cache._sq(e['uniq'])}'").fetchone()[0])
        row = {"file": e["file"], "action": e["action"], "reason": e["reason"], "n_rows_before": n_before}
        if e["action"] == "exclude":
            add(e["reason"], n_before)
            row["n_rows_after"] = 0
        elif e["action"] == "original":
            paths.append(e["uniq"])
            row["n_rows_after"] = n_before
        else:
            guard.safe_mkdir(vdir)
            out, meta = vdir / f"{e['file']}.parquet", vdir / f"{e['file']}.uniq.json"
            rows_p = cache_root / cache.ROWS_DIR / IOT23 / f"{e['file']}.parquet"
            sig = {"relabel": _sig(Path(e["relabel"])), "rows": _sig(rows_p), "label_source": st["label_source"]}
            r = json.loads(meta.read_text()) if out.exists() and meta.exists() else None
            if r is None or r.get("sig") != sig:
                r = build_one(con, rows_p, Path(e["relabel"]), out, contract, st["label_source"])
                r["sig"] = sig
                guard.safe_write_text(meta, json.dumps(r, ensure_ascii=False))
                log(f"[etiquetas {st['label_source']}] {e['file']}: {r['n_rows']:,} de {r['n_rows_csv']:,} filas, "
                    f"{r['n_unique_cells']:,} únicos por celda, {r['seconds']} s, RSS {guard.rss_gib():.2f} GiB")
            for t in r["transitions"]:
                if t["status"] != "incluido":
                    add(t["status"], t["n_rows"])
            row["n_rows_after"] = r["n_rows"]
            row["n_recuperadas_de_etiqueta_invalida"] = sum(
                t["n_rows"] for t in r["transitions"] if t["status"] == "incluido" and (t["l1_orig"] is None or t["l1_orig"] < 0))
            row["transitions"] = r["transitions"]
            paths.append(str(out))
        per_file.append(row)

    globs = [g for d in datasets if d != IOT23 for g in uniq.uniq_glob(cache_root, [d])]
    if not paths:
        raise LabelError("Ningún archivo de IoT-23 queda disponible con esta configuración de etiquetas.")
    usrc = "read_parquet([" + ", ".join("'" + cache._sq(g) + "'" for g in globs + paths) + "])"

    def by_class(src: str) -> list[dict]:
        cur = con.execute(f"""SELECT l1, l2_family, sum(n_rows)::BIGINT AS n_rows, count(*)::BIGINT AS n_unique_cells,
                              count(DISTINCT source_file)::INT AS n_files FROM {src} WHERE l1 >= 0
                              GROUP BY ALL ORDER BY ALL""")
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, x)) for x in cur.fetchall()]

    before_src = f"read_parquet('{cache._sq(str(cache_root / uniq.UNIQ_DIR / IOT23 / '*.parquet'))}')"
    after_src = "read_parquet([" + ", ".join("'" + cache._sq(p) + "'" for p in paths) + "])"
    report = {
        "settings": st, "units": "filas de CSV con etiqueta válida (n_rows); todas las particiones, sin abrir el test",
        "before_original": by_class(before_src), "after": by_class(after_src),
        "excluded_rows_by_reason": dict(sorted(excluded.items())),
        "n_files": {a: sum(1 for f in per_file if f["action"] == a) for a in ("relabel", "original", "exclude")},
        "files_without_relabel": [{"file": f["file"], "action": f["action"], "reason": f["reason"],
                                   "n_rows": f["n_rows_before"]} for f in per_file if f["action"] != "relabel"],
        "n_rows_recuperadas_de_etiqueta_invalida": sum(f.get("n_recuperadas_de_etiqueta_invalida", 0) for f in per_file),
        "files": per_file,
    }
    return usrc, report


def to_markdown(rep: dict) -> str:
    st = rep["settings"]
    n = lambda x: f"{int(x):,}".replace(",", ".")
    b = {(r["l1"], r["l2_family"]): r["n_rows"] for r in rep["before_original"]}
    a = {(r["l1"], r["l2_family"]): r["n_rows"] for r in rep["after"]}
    o = [f"Etiquetas de IoT-23: `label_source = {st['label_source']}`, `iot23_unrelabeled = {st['iot23_unrelabeled']}`, "
         f"derivados excluidos: {', '.join('`' + x + '`' for x in st['iot23_derived_subsets']) or 'ninguno'}. "
         f"Archivos: {rep['n_files']['relabel']} reetiquetados, {rep['n_files']['original']} con etiqueta original, "
         f"{rep['n_files']['exclude']} excluidos. Unidades: {rep['units']}.", "",
         "| l1 | l2_family | Antes (original) | Después |", "|---:|---|---:|---:|"]
    o += [f"| {k[0]} | `{k[1]}` | {n(b.get(k, 0))} | {n(a.get(k, 0))} |" for k in sorted(set(a) | set(b))]
    o += [f"| | **total** | {n(sum(b.values()))} | {n(sum(a.values()))} |", "",
          "| Motivo de exclusión | Filas |", "|---|---:|"]
    o += [f"| `{k}` | {n(v)} |" for k, v in rep["excluded_rows_by_reason"].items()] or ["| (ninguno) | 0 |"]
    o += ["", f"Filas con `Label` original inválida que ahora tienen etiqueta: {n(rep['n_rows_recuperadas_de_etiqueta_invalida'])}."]
    if rep["files_without_relabel"]:
        o += ["", "CSV sin etiqueta reetiquetada: " + "; ".join(
            f"`{f['file']}` ({f['action']}, {f['reason']}, {n(f['n_rows'])} filas)" for f in rep["files_without_relabel"]) + "."]
    return "\n".join(o) + "\n"


def run(cfg: dict, cache_root: Path, threads: int = 6, memory_limit: str = "4GB", log=print) -> dict | None:
    """Etapa `labels`: construye los únicos alternativos y devuelve el informe, sin muestrear."""
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    _, rep = prepare(cfg, cache_root, con, schema.get_contract(cfg.get("contract", schema.DEFAULT_CONTRACT)), log)
    if rep is None:
        log("etiquetas: la configuración usa las etiquetas originales sin exclusiones; nada que hacer")
        return None
    st = rep["settings"]
    d = guard.safe_mkdir(Path(cache_root) / VARIANT_DIR / st["label_source"])
    guard.safe_write_text(d / "labels_report.json", json.dumps(rep, indent=1, ensure_ascii=False, default=str))
    guard.safe_write_text(d / "labels_report.md", to_markdown(rep))
    log(to_markdown(rep))
    return rep

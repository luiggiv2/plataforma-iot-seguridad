"""
Censo completo de los datos de entrenamiento.

Fuentes: `rows/*.stats.json` (por archivo, escritos por `cache`), la caché de filas
(conteos exactos entre archivos) y el almacén de únicos. Escribe:

  output_v4/census/census.json            todo, legible por máquina
  output_v4/census/census_por_archivo.csv una fila por CSV
  output_v4/census/taxonomy_support.json  qué clases finas tienen dos fuentes o más
  docs/censo_datos.md                     resumen en español
"""

from __future__ import annotations

import csv
import io
import json
import time
from pathlib import Path

from . import cache, guard, schema, sources, taxonomy, uniq


def fmt(n) -> str:
    if n is None:
        return "—"
    if isinstance(n, float) and not float(n).is_integer():
        return f"{n:,.4f}".replace(",", "X").replace(".", ",").replace("X", ".")
    return f"{int(n):,}".replace(",", ".")


def pct(a, b) -> str:
    return "—" if not b else f"{100 * a / b:.1f} %".replace(".", ",")


def _rows(con, sql: str) -> list[dict]:
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def compute(cache_root: Path, threads: int = 6, memory_limit: str = "4GB", log=print) -> dict:
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    stats = cache.load_stats(cache_root)
    R = "read_parquet([" + ", ".join("'" + cache._sq(g) + "'" for g in cache.rows_glob(cache_root)) + "])"
    U = uniq.sql_source(cache_root)
    S = "', '".join(taxonomy.SENTINELS)
    t0 = time.time()
    c: dict = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "contract": schema.DEFAULT_CONTRACT,
               "hash_note": "hash() de DuckDB, 64 bits. feat_hash: vector v4-a en float32; raw_hash: 77 base crudas en float64."}

    c["files"] = [{k: s[k] for k in ("dataset", "source_file", "n_rows", "n_label_dash", "n_unique_feat",
                                     "n_unique_raw77", "n_unique_obs", "n_groups", "n_ts_null",
                                     "ts_min", "ts_max", "csv_size_bytes", "labels")}
                  | {"measured_extractor": s["fingerprint"]["measured_extractor"]} for s in stats]
    c["n_files"] = len(stats)
    c["n_rows_total"] = sum(s["n_rows"] for s in stats)
    log(f"censo: {c['n_files']} archivos, {c['n_rows_total']:,} filas")

    # Los count(DISTINCT) sobre 107 M de filas se hacen de uno en uno y como
    # `SELECT DISTINCT` + conteo: así DuckDB puede volcar a disco y no agota la memoria.
    def distinct_by(keys: str, h: str) -> dict:
        k = f"{keys}, " if keys else ""
        g = f"GROUP BY {keys}" if keys else ""
        rows = con.execute(f"SELECT {k}count(*) FROM (SELECT DISTINCT {k}{h} FROM {R}) {g}").fetchall()
        return {tuple(r[:-1]): int(r[-1]) for r in rows}

    c["by_dataset"] = _rows(con, f"""
        SELECT dataset, count(*) AS n_rows, count(DISTINCT source_file) AS n_files,
               sum((l1 = 0)::INT) AS n_benign, sum((l1 = 1)::INT) AS n_malicious,
               sum((l1 = -1)::INT) AS n_invalid, sum((label_raw IN ('-', ''))::INT) AS n_label_dash,
               count(DISTINCT group_id) AS n_groups
        FROM {R} GROUP BY dataset ORDER BY dataset""")
    c["global"] = {"n_rows": c["n_rows_total"]}
    for name, h in (("n_unique_feat", "feat_hash"), ("n_unique_raw77", "raw_hash"), ("n_unique_obs", "obs_hash")):
        per = distinct_by("dataset", h)
        for d in c["by_dataset"]:
            d[name] = per.get((d["dataset"],), 0)
        c["global"][name] = distinct_by("", h)[()]
        log(f"censo: {name} ({time.time() - t0:.0f} s)")
    c["global_valid"] = _rows(con, f"SELECT sum(n_rows) AS n_rows, count(*) AS n_unique_cells FROM {U}")[0]
    c["global_valid"]["n_unique_feat"] = con.execute(
        f"SELECT count(*) FROM (SELECT DISTINCT feat_hash FROM {U})").fetchone()[0]
    c["label_crosstab"] = _rows(con, f"""
        SELECT dataset, label_raw, detailed_raw, any_value(l1) AS l1, any_value(l2_family) AS l2_family,
               any_value(l2_fine) AS l2_fine, count(*) AS n_rows,
               count(DISTINCT source_file) AS n_files, count(DISTINCT group_id) AS n_groups
        FROM {R} GROUP BY dataset, label_raw, detailed_raw ORDER BY dataset, n_rows DESC""")
    per = distinct_by("dataset, label_raw, detailed_raw", "feat_hash")
    for r in c["label_crosstab"]:
        r["n_unique_feat"] = per.get((r["dataset"], r["label_raw"], r["detailed_raw"]), 0)
    log(f"censo: tabla de etiquetas ({time.time() - t0:.0f} s)")
    c["by_dataset_l1"] = _rows(con, f"""
        SELECT dataset, l1, sum(n_rows) AS n_rows, count(DISTINCT feat_hash) AS n_unique_feat,
               count(*) AS n_unique_cells, count(DISTINCT group_id) AS n_groups,
               count(DISTINCT source_file) AS n_files
        FROM {U} GROUP BY dataset, l1 ORDER BY dataset, l1""")
    c["by_dataset_family"] = _rows(con, f"""
        SELECT dataset, l1, l2_family, sum(n_rows) AS n_rows, count(DISTINCT feat_hash) AS n_unique_feat,
               count(DISTINCT group_id) AS n_groups, count(DISTINCT source_file) AS n_files
        FROM {U} GROUP BY dataset, l1, l2_family ORDER BY dataset, l1, l2_family""")
    c["by_dataset_fine"] = _rows(con, f"""
        SELECT dataset, l2_family, l2_fine, sum(n_rows) AS n, count(DISTINCT feat_hash) AS n_unique_feat,
               count(DISTINCT group_id) AS n_groups
        FROM {U} WHERE l1 = 1 GROUP BY dataset, l2_family, l2_fine ORDER BY dataset, l2_family, l2_fine""")
    c["by_family_all_sources"] = _rows(con, f"""
        SELECT l2_family, sum(n_rows) AS n_rows, count(DISTINCT feat_hash) AS n_unique_feat,
               count(DISTINCT dataset) AS n_sources FROM {U} GROUP BY l2_family ORDER BY l2_family""")
    # Vectores con etiqueta L1 contradictoria y vectores compartidos entre datasets
    c["l1_conflicts"] = _rows(con, f"""
        WITH v AS (SELECT dataset, feat_hash, min(l1) AS a, max(l1) AS b, sum(n_rows) AS n,
                          sum(CASE WHEN l1 = 0 THEN n_rows ELSE 0 END) AS nb FROM {U} GROUP BY dataset, feat_hash)
        SELECT dataset, count(*) AS n_vectors, sum(n) AS n_rows, sum(nb) AS n_rows_benign
        FROM v WHERE a <> b GROUP BY dataset ORDER BY dataset""")
    c["cross_dataset_vectors"] = _rows(con, f"""
        WITH v AS (SELECT feat_hash, count(DISTINCT dataset) AS k, string_agg(DISTINCT dataset, ' + ' ORDER BY dataset) AS ds,
                          sum(n_rows) AS n FROM {U} GROUP BY feat_hash)
        SELECT ds AS datasets, count(*) AS n_vectors, sum(n) AS n_rows FROM v WHERE k > 1 GROUP BY ds ORDER BY ds""")
    c["count_distribution"] = _rows(con, f"""
        WITH v AS (SELECT dataset, feat_hash, sum(n_rows) AS n FROM {U} GROUP BY dataset, feat_hash)
        SELECT dataset, count(*) AS n_vectors, sum((n = 1)::INT) AS n_singletons,
               quantile_cont(n, 0.5) AS p50, quantile_cont(n, 0.99) AS p99, max(n) AS max_count,
               sum(CASE WHEN n >= 1000 THEN n ELSE 0 END) AS rows_in_vectors_ge_1000
        FROM v GROUP BY dataset ORDER BY dataset""")
    log(f"censo: únicos y conflictos ({time.time() - t0:.0f} s)")

    # Columnas constantes y huellas de extractor
    cols: dict = {}
    for s in stats:
        d = cols.setdefault(s["dataset"], {})
        for k, v in s["columns"].items():
            e = d.setdefault(k, {"min": None, "max": None, "nulls": 0})
            for f, op in (("min", min), ("max", max)):
                if v[f] is not None:
                    e[f] = v[f] if e[f] is None else op(e[f], v[f])
            e["nulls"] += v["nulls"]
    c["columns_by_dataset"] = cols
    c["constant_columns_by_dataset"] = {d: sorted(k for k, v in m.items() if v["min"] == v["max"])
                                        for d, m in cols.items()}
    allc = set.intersection(*[set(v) for v in c["constant_columns_by_dataset"].values()])
    c["constant_columns_all_sources"] = sorted(
        k for k in allc if len({cols[d][k]["min"] for d in cols}) == 1)
    c["dropped_columns"] = schema.get_contract().dropped
    fps: dict = {}
    for s in stats:
        fps.setdefault(s["dataset"], []).append(s)
    c["extractor_fingerprint"] = {}
    for d, lst in fps.items():
        w = [(s["fingerprint"], s["fingerprint"]["n_sample"] or 0) for s in lst]

        def wavg(key, w=w):
            num = sum(f[key] * n for f, n in w if f.get(key) is not None)
            den = sum(n for f, n in w if f.get(key) is not None)
            return None if not den else round(num / den, 5)
        c["extractor_fingerprint"][d] = {
            "declared": sources.SOURCES[d].extractor,
            "measured": sorted({s["fingerprint"]["measured_extractor"] for s in lst}),
            **{k: wavg(k) for k in ("std_ratio_n2", "tcp_fwd_len_min_zero", "zero_duration", "bulk_nonzero",
                                    "subflow_equals_totals", "non_tcp_init_win_minus1")},
            "max_pkts_s_zero_duration": max((s["fingerprint"]["max_pkts_s_zero_duration"] or 0) for s in lst),
            "sample": "primeras 200.000 filas crudas de cada CSV",
        }
    c["taxonomy_support"] = taxonomy.supported_fine_classes(c["by_dataset_fine"])
    c["taxonomy_doubtful"] = taxonomy.DOUBTFUL
    c["seconds"] = round(time.time() - t0, 1)
    return c


def usable_table(c: dict, ratios=(1, 2, 4)) -> list[dict]:
    """Cuántos vectores distintos se pueden usar por fuente, según el equilibrio que se exija."""
    out = []
    by = {(r["dataset"], r["l1"]): r for r in c["by_dataset_l1"]}
    unobs = {r["dataset"]: r["n_unique_feat"] for r in c["by_dataset_family"]
             if r["l2_family"] == taxonomy.NOT_OBSERVABLE}
    for d in sorted({k[0] for k in by}):
        b = by.get((d, 0), {}).get("n_unique_feat", 0)
        m = by.get((d, 1), {}).get("n_unique_feat", 0) - unobs.get(d, 0)
        row = {"dataset": d, "unique_benign": b, "unique_malicious_observable": m, "all": b + m}
        for r in ratios:
            lo, hi = min(b, m), max(b, m)
            row[f"balanced_1_to_{r}"] = lo + min(hi, r * lo)
        out.append(row)
    return out


def to_markdown(c: dict) -> str:
    o = io.StringIO()
    w = lambda s="": o.write(s + "\n")  # noqa: E731
    g, gv = c["global"], c["global_valid"]
    w("# Censo de datos de entrenamiento (v4)")
    w()
    w(f"Generado el {c['generated']} por `training_v4/census.py` a partir de `cache_v4/`. "
      f"Datos completos en `Datasets_IoT/output_v4/census/census.json` y `census_por_archivo.csv`.")
    w()
    w("## 1. Resumen")
    w()
    w(f"- Se leyeron **{c['n_files']} de {sources.EXPECTED_TOTAL_CSV} CSV**: {fmt(c['n_rows_total'])} filas.")
    w(f"- Filas con etiqueta válida: {fmt(gv['n_rows'])}. Filas con `Label=\"-\"`: "
      f"{fmt(sum(d['n_label_dash'] for d in c['by_dataset']))} (todas de IoT-23; no se usan).")
    w(f"- **Vectores de características distintos: {fmt(g['n_unique_feat'])}** "
      f"({pct(g['n_unique_feat'], g['n_rows'])} de las filas). Con el criterio de v2 "
      f"(77 columnas crudas en float64): {fmt(g['n_unique_raw77'])}.")
    w(f"- Observaciones distintas (mismo flujo, mismos identificadores y mismo instante): {fmt(g['n_unique_obs'])}.")
    w(f"- Vectores únicos por celda (grupo, clase): {fmt(gv['n_unique_cells'])}. "
      "Es el tamaño del almacén `cache_v4/uniq`, de donde sale todo el muestreo.")
    w()
    w("Un vector es la tupla de las 68 características guardadas del contrato `cicflow_legacy_v4a` en float32 "
      "(las 8 derivadas son función de ellas). Dos filas con el mismo vector son indistinguibles para el modelo.")
    w()
    w("## 2. Por dataset")
    w()
    w("| Dataset | CSV | Filas | Benignas | Maliciosas | `Label=\"-\"` | Únicos (v4-a) | Únicos (77 crudas) | Observaciones distintas | Grupos |")
    w("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for d in c["by_dataset"]:
        w(f"| {d['dataset']} | {d['n_files']} | {fmt(d['n_rows'])} | {fmt(d['n_benign'])} | {fmt(d['n_malicious'])} | "
          f"{fmt(d['n_label_dash'])} | {fmt(d['n_unique_feat'])} | {fmt(d['n_unique_raw77'])} | "
          f"{fmt(d['n_unique_obs'])} | {fmt(d['n_groups'])} |")
    w()
    w("## 3. Únicos por dataset y clase")
    w()
    w("| Dataset | L1 | Familia L2 | Filas | Vectores únicos | % único | Grupos | CSV |")
    w("|---|---|---|---:|---:|---:|---:|---:|")
    for r in c["by_dataset_family"]:
        w(f"| {r['dataset']} | {'benigno' if r['l1'] == 0 else 'malicioso'} | `{r['l2_family']}` | {fmt(r['n_rows'])} | "
          f"{fmt(r['n_unique_feat'])} | {pct(r['n_unique_feat'], r['n_rows'])} | {fmt(r['n_groups'])} | {fmt(r['n_files'])} |")
    w()
    w("Totales por dataset y L1:")
    w()
    w("| Dataset | L1 | Filas | Vectores únicos | Únicos por celda |")
    w("|---|---|---:|---:|---:|")
    for r in c["by_dataset_l1"]:
        w(f"| {r['dataset']} | {'benigno' if r['l1'] == 0 else 'malicioso'} | {fmt(r['n_rows'])} | "
          f"{fmt(r['n_unique_feat'])} | {fmt(r['n_unique_cells'])} |")
    w()
    w("## 4. Cuántos flujos distintos se pueden usar")
    w()
    w("v2 cargó unos 3,4 M de filas de 16 archivos y se quedó con 1,27 M tras deduplicar. "
      f"Leyendo los 123 archivos hay **{fmt(g['n_unique_feat'])} vectores distintos**. "
      "No todos sirven por igual: el límite real lo pone el equilibrio benigno/malicioso dentro de cada fuente.")
    w()
    w("| Dataset | Únicos benignos | Únicos maliciosos observables | Todos | Equilibrio 1:1 | Hasta 1:2 | Hasta 1:4 |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    tot = {}
    for r in usable_table(c):
        w(f"| {r['dataset']} | {fmt(r['unique_benign'])} | {fmt(r['unique_malicious_observable'])} | {fmt(r['all'])} | "
          f"{fmt(r['balanced_1_to_1'])} | {fmt(r['balanced_1_to_2'])} | {fmt(r['balanced_1_to_4'])} |")
        for k, v in r.items():
            if k != "dataset":
                tot[k] = tot.get(k, 0) + v
    w(f"| **Total** | {fmt(tot['unique_benign'])} | {fmt(tot['unique_malicious_observable'])} | {fmt(tot['all'])} | "
      f"{fmt(tot['balanced_1_to_1'])} | {fmt(tot['balanced_1_to_2'])} | {fmt(tot['balanced_1_to_4'])} |")
    w()
    w("Las columnas de equilibrio toman todos los vectores de la clase escasa y, de la abundante, como mucho "
      "1, 2 o 4 veces esa cantidad. Estas cifras son antes de partir: a train le toca cerca del 70 %. "
      "Las filas repetidas no se pierden: cada vector guarda su conteo y entra como `sample_weight`.")
    w()
    w("Reparto de repeticiones por vector:")
    w()
    w("| Dataset | Vectores | Aparecen una sola vez | Mediana | p99 | Máximo | Filas en vectores con ≥ 1.000 repeticiones |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    for r in c["count_distribution"]:
        w(f"| {r['dataset']} | {fmt(r['n_vectors'])} | {fmt(r['n_singletons'])} | {fmt(float(r['p50']))} | "
          f"{fmt(float(r['p99']))} | {fmt(r['max_count'])} | {fmt(r['rows_in_vectors_ge_1000'])} |")
    w()
    w("## 5. Vectores con etiqueta contradictoria y vectores compartidos entre datasets")
    w()
    w("Vectores que aparecen como benignos y como maliciosos dentro del mismo dataset (el modelo no puede separarlos):")
    w()
    w("| Dataset | Vectores | Filas afectadas | De ellas, benignas |")
    w("|---|---:|---:|---:|")
    for r in c["l1_conflicts"]:
        w(f"| {r['dataset']} | {fmt(r['n_vectors'])} | {fmt(r['n_rows'])} | {fmt(r['n_rows_benign'])} |")
    w()
    w("Vectores idénticos en más de un dataset:")
    w()
    w("| Datasets | Vectores | Filas |")
    w("|---|---:|---:|")
    for r in c["cross_dataset_vectors"]:
        w(f"| {r['datasets']} | {fmt(r['n_vectors'])} | {fmt(r['n_rows'])} |")
    if not c["cross_dataset_vectors"]:
        w("| (ninguno) | 0 | 0 |")
    w()
    w("## 6. Etiquetas crudas y su destino en la taxonomía")
    w()
    w("| Dataset | `Label` | `Detailed_Label` | L1 | Familia | Fina candidata | Filas | Únicos | CSV | Grupos |")
    w("|---|---|---|---:|---|---|---:|---:|---:|---:|")
    for r in c["label_crosstab"]:
        w(f"| {r['dataset']} | {r['label_raw']} | {r['detailed_raw']} | {r['l1']} | `{r['l2_family']}` | `{r['l2_fine']}` | "
          f"{fmt(r['n_rows'])} | {fmt(r['n_unique_feat'])} | {r['n_files']} | {fmt(r['n_groups'])} |")
    w()
    ts = c["taxonomy_support"]
    w("Soporte por fuentes (regla: una clase solo se evalúa en un nivel si aparece en dos fuentes o más):")
    w()
    w(f"- Familias con dos fuentes o más: {', '.join('`' + f + '`' for f in ts['multi_source_families'])}.")
    w(f"- Familias de una sola fuente (se reportan aparte): {', '.join('`' + f + '`' for f in ts['single_source_families'])}.")
    w(f"- Clases finas con dos fuentes o más: "
      f"{', '.join('`' + k + '` (' + ' + '.join(v) + ')' for k, v in sorted(ts['supported_fine'].items())) or 'ninguna'}.")
    w()
    w("## 7. Huella de extractor por fuente")
    w()
    w("Medida sobre las primeras 200.000 filas crudas de cada CSV, antes del post-proceso.")
    w()
    w("| Dataset | Declarado | Medido | std/(máx−mín) con 2 paquetes | TCP con `Fwd Pkt Len Min`=0 | Duración 0 | Bulk ≠ 0 | Subflow = totales | No TCP con ventana −1 |")
    w("|---|---|---|---:|---:|---:|---:|---:|---:|")
    for d, f in c["extractor_fingerprint"].items():
        w(f"| {d} | {f['declared']} | {', '.join(f['measured'])} | {fmt(f['std_ratio_n2'])} | {fmt(f['tcp_fwd_len_min_zero'])} | "
          f"{fmt(f['zero_duration'])} | {fmt(f['bulk_nonzero'])} | {fmt(f['subflow_equals_totals'])} | {fmt(f['non_tcp_init_win_minus1'])} |")
    w()
    w("Con 2 paquetes, la desviación poblacional vale 0,5·(máx−mín) y la muestral 0,7071·(máx−mín): así se distingue "
      "`np.std` (extractor Python) de CICFlowMeter Java. Los archivos con huella «indeterminado» no tienen flujos de "
      "2 paquetes con longitudes distintas en la muestra.")
    w()
    w("## 8. Columnas constantes")
    w()
    w(f"- Retiradas del contrato v4-a: {', '.join('`' + k + '`' for k in c['dropped_columns'])}.")
    w(f"- Constantes en las tres fuentes tras el post-proceso (se conservan en el contrato y se declaran): "
      f"{', '.join('`' + k + '`' for k in c['constant_columns_all_sources']) or 'ninguna'}.")
    for d, lst in c["constant_columns_by_dataset"].items():
        w(f"- Constantes en {d}: {', '.join('`' + k + '`' for k in lst) or 'ninguna'}.")
    w()
    w("## 9. Por archivo")
    w()
    w("| Dataset | Archivo | Filas | `Label=\"-\"` | Únicos (v4-a) | Únicos (77 crudas) | Observaciones | Grupos | Etiquetas detalladas (filas) |")
    w("|---|---|---:|---:|---:|---:|---:|---:|---|")
    for f in sorted(c["files"], key=lambda f: (f["dataset"], f["source_file"])):
        lab: dict = {}
        for x in f["labels"]:
            lab[x["detailed_raw"]] = lab.get(x["detailed_raw"], 0) + x["n"]
        labs = "; ".join(f"{k}: {fmt(v)}" for k, v in sorted(lab.items(), key=lambda kv: -kv[1]))
        w(f"| {f['dataset']} | {f['source_file']} | {fmt(f['n_rows'])} | {fmt(f['n_label_dash'])} | {fmt(f['n_unique_feat'])} | "
          f"{fmt(f['n_unique_raw77'])} | {fmt(f['n_unique_obs'])} | {fmt(f['n_groups'])} | {labs} |")
    w()
    return o.getvalue()


def run(cache_root: Path, output_root: Path, threads: int = 6, memory_limit: str = "4GB",
        log=print, docs: bool = True) -> dict:
    c = compute(cache_root, threads, memory_limit, log)
    out = guard.safe_mkdir(Path(output_root) / "census")
    guard.safe_write_text(out / "census.json", json.dumps(c, indent=1, ensure_ascii=False, default=str))
    guard.safe_write_text(out / "taxonomy_support.json",
                          json.dumps(c["taxonomy_support"], indent=1, ensure_ascii=False))
    buf = io.StringIO()
    wr = csv.writer(buf)
    keys = ["dataset", "source_file", "n_rows", "n_label_dash", "n_unique_feat", "n_unique_raw77",
            "n_unique_obs", "n_groups", "n_ts_null", "ts_min", "ts_max", "csv_size_bytes", "measured_extractor"]
    wr.writerow(keys)
    for f in c["files"]:
        wr.writerow([f[k] for k in keys])
    guard.safe_write_text(out / "census_por_archivo.csv", buf.getvalue())
    if docs:
        guard.safe_write_text(guard.DOCS_ROOT / "censo_datos.md", to_markdown(c))
    log(f"censo escrito en {out} ({c['seconds']} s)")
    return c

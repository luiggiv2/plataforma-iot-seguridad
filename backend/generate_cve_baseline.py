"""
Generación de la línea base de exposición de vulnerabilidades (CVE) para IoT
doméstico — Objetivo Específico 1 (OE1).

Consulta la API de NVD (NIST) mediante el NVDService del backend, filtra CVEs de
severidad CRITICAL y HIGH por categoría de dispositivo IoT doméstico (alineadas
con el testbed de la tesis), y produce una línea base de exposición reproducible:
  - distribución por severidad,
  - estadísticas CVSS (media, mediana, máximo),
  - top CWEs (debilidades más frecuentes),
  - top vendors/productos afectados (desde CPE),
  - magnitud de exposición por categoría (totalResults en NVD),
  - tabla de CVEs representativas (mayor CVSS).

Salidas (en backend/cve_baseline/):
  - cve_baseline_summary.json   métricas agregadas
  - cve_baseline_per_category.json  conteos por categoría
  - cve_baseline_table.md       tablas listas para el cap. 9

Uso:
    cd backend && source venv/bin/activate && python generate_cve_baseline.py
"""
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone

# Permitir importar el paquete app
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.config import settings
from app.services.nvd_service import NVDService

# Categorías de IoT doméstico alineadas con el testbed (keyword NVD -> etiqueta)
CATEGORIES = {
    "ip camera": "Cámara IP / videovigilancia",
    "smart home": "Hub / ecosistema smart home",
    "smart lock": "Cerradura inteligente",
    "smart tv": "Smart TV",
    "smart speaker": "Altavoz inteligente",
    "wireless router": "Router / gateway doméstico",
    "smart thermostat": "Termostato inteligente",
    "smart plug": "Enchufe / interruptor inteligente",
}

SEVERITIES = ["CRITICAL", "HIGH"]
SAMPLE_PER_QUERY = 1000  # muestra para estadísticas; totalResults da la magnitud real
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_baseline")


def vendor_product_from_cpe(cpe: str):
    """cpe:2.3:o:vendor:product:version:... -> (vendor, product)"""
    parts = cpe.split(":")
    if len(parts) >= 5:
        return parts[3], parts[4]
    return None, None


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    api_key = settings.nvd_api_key or None
    svc = NVDService(db_session=None, api_key=api_key)
    print(f"NVD baseline — API key: {'sí' if api_key else 'no'}")

    per_category = {}
    unique_cves = {}          # cve_id -> parsed dict (dedup global)
    total_requests = 0

    for keyword, label in CATEGORIES.items():
        per_category[keyword] = {"label": label, "by_severity": {}}
        for sev in SEVERITIES:
            resp = svc.search_cves(
                keyword=keyword,
                cvss_v3_severity=sev,
                results_per_page=SAMPLE_PER_QUERY,
                start_index=0,
            )
            total_requests += 1
            if not resp:
                print(f"  [WARN] sin respuesta: {keyword} / {sev}")
                per_category[keyword]["by_severity"][sev] = {"total": 0, "fetched": 0}
                continue

            total = resp.get("totalResults", 0)
            vulns = resp.get("vulnerabilities", []) or []
            per_category[keyword]["by_severity"][sev] = {
                "total": total,
                "fetched": len(vulns),
            }
            print(f"  {keyword:<18} {sev:<8} total={total:<6} muestra={len(vulns)}")

            for raw in vulns:
                try:
                    parsed = svc.parse_cve_data(raw)
                except Exception as e:
                    continue
                cid = parsed.get("cve_id")
                if cid and cid not in unique_cves:
                    parsed["_matched_category"] = label
                    unique_cves[cid] = parsed

    # ---- Agregados globales sobre el conjunto único ----
    cves = list(unique_cves.values())
    n = len(cves)

    sev_counts = Counter((c.get("severity") or "unknown").lower() for c in cves)
    scores = sorted([c["cvss_score"] for c in cves if c.get("cvss_score")])
    if scores:
        avg = round(sum(scores) / len(scores), 2)
        mid = len(scores) // 2
        median = round(scores[mid] if len(scores) % 2 else (scores[mid - 1] + scores[mid]) / 2, 2)
        cmax = round(max(scores), 2)
    else:
        avg = median = cmax = 0.0

    cwe_counter = Counter()
    for c in cves:
        for cwe in (c.get("cwe_ids") or []):
            if cwe.startswith("CWE-"):
                cwe_counter[cwe] += 1

    vendor_counter = Counter()
    product_counter = Counter()
    for c in cves:
        seen_v, seen_p = set(), set()
        for ap in (c.get("affected_products") or []):
            v, p = vendor_product_from_cpe(ap.get("cpe", ""))
            if v and v not in seen_v:
                vendor_counter[v] += 1
                seen_v.add(v)
            if v and p and (v, p) not in seen_p:
                product_counter[f"{v}:{p}"] += 1
                seen_p.add((v, p))

    # CVEs representativas (mayor CVSS)
    top_cves = sorted(cves, key=lambda c: c.get("cvss_score", 0), reverse=True)[:15]

    # Magnitud de exposición por categoría (suma de totalResults críticas+altas)
    cat_magnitude = []
    for kw, d in per_category.items():
        crit = d["by_severity"].get("CRITICAL", {}).get("total", 0)
        high = d["by_severity"].get("HIGH", {}).get("total", 0)
        cat_magnitude.append({
            "category": d["label"],
            "keyword": kw,
            "critical": crit,
            "high": high,
            "total": crit + high,
        })
    cat_magnitude.sort(key=lambda x: x["total"], reverse=True)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology": (
            "Consulta a NVD API 2.0 por keyword de categoría IoT doméstico, filtrada a "
            "severidad CVSS v3 CRITICAL y HIGH. 'total' por categoría = totalResults de NVD "
            "(magnitud de exposición). Estadísticas agregadas calculadas sobre el conjunto "
            f"ÚNICO deduplicado de CVEs recolectadas (muestra de hasta {SAMPLE_PER_QUERY} por "
            "consulta). El emparejamiento por keyword es aproximado (limitación reconocida)."
        ),
        "categories": list(CATEGORIES.values()),
        "severities": SEVERITIES,
        "total_requests": total_requests,
        "unique_cves_collected": n,
        "severity_distribution": {
            s: {"count": sev_counts.get(s, 0),
                "percentage": round(sev_counts.get(s, 0) / n * 100, 1) if n else 0.0}
            for s in ["critical", "high", "medium", "low", "unknown"]
        },
        "cvss_stats": {"average": avg, "median": median, "max": cmax},
        "top_cwes": [{"cwe_id": c, "count": n_} for c, n_ in cwe_counter.most_common(10)],
        "top_vendors": [{"vendor": v, "cve_count": n_} for v, n_ in vendor_counter.most_common(10)],
        "top_products": [{"product": p, "cve_count": n_} for p, n_ in product_counter.most_common(10)],
        "exposure_by_category": cat_magnitude,
        "representative_cves": [
            {
                "cve_id": c["cve_id"],
                "severity": c["severity"],
                "cvss_score": c["cvss_score"],
                "category": c.get("_matched_category"),
                "cwe_ids": c.get("cwe_ids", []),
                "description": (c.get("description", "")[:240]),
            }
            for c in top_cves
        ],
    }

    with open(os.path.join(OUTPUT_DIR, "cve_baseline_summary.json"), "w") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    with open(os.path.join(OUTPUT_DIR, "cve_baseline_per_category.json"), "w") as f:
        json.dump(per_category, f, indent=2, ensure_ascii=False)

    # ---- Tabla Markdown lista para el cap. 9 ----
    md = []
    md.append("# Línea base de exposición de vulnerabilidades (CVE) — IoT doméstico\n")
    md.append(f"**Fuente:** NVD API 2.0 (NIST). **Fecha de corte:** {summary['generated_at'][:10]}.")
    md.append(f"**Severidades:** CRITICAL + HIGH. **CVEs únicas recolectadas:** {n}. "
              f"**Consultas API:** {total_requests}.\n")
    md.append("> Metodología: búsqueda por keyword de categoría IoT doméstico filtrada por "
              "severidad CVSS v3. El conteo por categoría corresponde a `totalResults` de NVD; "
              "las estadísticas agregadas se calculan sobre el conjunto único recolectado. "
              "El emparejamiento por keyword es aproximado (limitación reconocida).\n")

    md.append("## Distribución por severidad (conjunto recolectado)\n")
    md.append("| Severidad | CVEs | % |")
    md.append("|---|---:|---:|")
    for s in ["critical", "high"]:
        d = summary["severity_distribution"][s]
        md.append(f"| {s.capitalize()} | {d['count']} | {d['percentage']}% |")
    md.append("")
    md.append(f"**CVSS** — media {avg} · mediana {median} · máximo {cmax}\n")

    md.append("## Magnitud de exposición por categoría (totalResults en NVD)\n")
    md.append("| Categoría de dispositivo | Críticas | Altas | Total |")
    md.append("|---|---:|---:|---:|")
    for c in cat_magnitude:
        md.append(f"| {c['category']} | {c['critical']} | {c['high']} | {c['total']} |")
    md.append("")

    md.append("## Top 10 debilidades (CWE) más frecuentes\n")
    md.append("| CWE | Frecuencia |")
    md.append("|---|---:|")
    for c in summary["top_cwes"]:
        md.append(f"| {c['cwe_id']} | {c['count']} |")
    md.append("")

    md.append("## Top 10 fabricantes más afectados\n")
    md.append("| Fabricante | CVEs |")
    md.append("|---|---:|")
    for v in summary["top_vendors"]:
        md.append(f"| {v['vendor']} | {v['cve_count']} |")
    md.append("")

    md.append("## CVEs representativas (mayor CVSS)\n")
    md.append("| CVE | Severidad | CVSS | Categoría | CWE |")
    md.append("|---|---|---:|---|---|")
    for c in summary["representative_cves"]:
        cwe = ", ".join(c["cwe_ids"][:2]) if c["cwe_ids"] else "—"
        md.append(f"| {c['cve_id']} | {c['severity']} | {c['cvss_score']} | {c['category']} | {cwe} |")
    md.append("")

    with open(os.path.join(OUTPUT_DIR, "cve_baseline_table.md"), "w") as f:
        f.write("\n".join(md))

    print("\n=== RESUMEN ===")
    print(f"CVEs únicas: {n} | críticas: {sev_counts.get('critical',0)} | altas: {sev_counts.get('high',0)}")
    print(f"CVSS media/mediana/máx: {avg}/{median}/{cmax}")
    print(f"Top CWE: {summary['top_cwes'][:3]}")
    print(f"Salidas en: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()

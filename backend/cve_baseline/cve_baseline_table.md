# Línea base de exposición de vulnerabilidades (CVE) — IoT doméstico

**Fuente:** NVD API 2.0 (NIST). **Fecha de corte:** 2026-06-26.
**Severidades:** CRITICAL + HIGH. **CVEs únicas recolectadas:** 335. **Consultas API:** 16.

> Metodología: búsqueda por keyword de categoría IoT doméstico filtrada por severidad CVSS v3. El conteo por categoría corresponde a `totalResults` de NVD; las estadísticas agregadas se calculan sobre el conjunto único recolectado. El emparejamiento por keyword es aproximado (limitación reconocida).

## Distribución por severidad (conjunto recolectado)

| Severidad | CVEs | % |
|---|---:|---:|
| Critical | 125 | 37.3% |
| High | 198 | 59.1% |

**CVSS** — media 8.55 · mediana 8.8 · máximo 10.0

## Magnitud de exposición por categoría (totalResults en NVD)

| Categoría de dispositivo | Críticas | Altas | Total |
|---|---:|---:|---:|
| Cámara IP / videovigilancia | 71 | 90 | 161 |
| Router / gateway doméstico | 37 | 59 | 96 |
| Hub / ecosistema smart home | 12 | 14 | 26 |
| Enchufe / interruptor inteligente | 9 | 17 | 26 |
| Smart TV | 6 | 9 | 15 |
| Cerradura inteligente | 0 | 9 | 9 |
| Altavoz inteligente | 0 | 3 | 3 |
| Termostato inteligente | 0 | 0 | 0 |

## Top 10 debilidades (CWE) más frecuentes

| CWE | Frecuencia |
|---|---:|
| CWE-78 | 48 |
| CWE-787 | 32 |
| CWE-287 | 29 |
| CWE-77 | 28 |
| CWE-119 | 27 |
| CWE-352 | 26 |
| CWE-798 | 21 |
| CWE-20 | 20 |
| CWE-121 | 19 |
| CWE-200 | 17 |

## Top 10 fabricantes más afectados

| Fabricante | CVEs |
|---|---:|
| dlink | 24 |
| cisco | 21 |
| bosch | 12 |
| elecom | 11 |
| zavio | 9 |
| geutebrueck | 8 |
| axis | 8 |
| vivotek | 8 |
| sony | 6 |
| tp-link | 6 |

## CVEs representativas (mayor CVSS)

| CVE | Severidad | CVSS | Categoría | CWE |
|---|---|---:|---|---|
| CVE-2020-6769 | critical | 10.0 | Cámara IP / videovigilancia | CWE-306, CWE-306 |
| CVE-2023-6248 | critical | 10.0 | Cámara IP / videovigilancia | CWE-94, CWE-200 |
| CVE-2022-24796 | critical | 10.0 | Hub / ecosistema smart home | CWE-78 |
| CVE-2018-6692 | critical | 10.0 | Enchufe / interruptor inteligente | CWE-787 |
| CVE-2016-9155 | critical | 9.8 | Cámara IP / videovigilancia | CWE-284 |
| CVE-2017-5674 | critical | 9.8 | Cámara IP / videovigilancia | CWE-200 |
| CVE-2017-7462 | critical | 9.8 | Cámara IP / videovigilancia | CWE-22, CWE-798 |
| CVE-2017-8224 | critical | 9.8 | Cámara IP / videovigilancia | CWE-798 |
| CVE-2017-8225 | critical | 9.8 | Cámara IP / videovigilancia | CWE-522 |
| CVE-2017-5173 | critical | 9.8 | Cámara IP / videovigilancia | CWE-78, CWE-78 |
| CVE-2017-5174 | critical | 9.8 | Cámara IP / videovigilancia | CWE-288 |
| CVE-2017-16566 | critical | 9.8 | Cámara IP / videovigilancia | CWE-287 |
| CVE-2017-9315 | critical | 9.8 | Cámara IP / videovigilancia | — |
| CVE-2017-17761 | critical | 9.8 | Cámara IP / videovigilancia | — |
| CVE-2017-16725 | critical | 9.8 | Cámara IP / videovigilancia | CWE-119 |

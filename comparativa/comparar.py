#!/usr/bin/env python3
"""Compara los umbrales de la plataforma con Suricata y Zeek sobre el mismo tráfico.

    python comparar.py CARPETA_FLUJOS CARPETA_SALIDA

CARPETA_FLUJOS: flujos ya analizados por el modelo (flujos_hogar_*.parquet, casas sin
ataques; flujos_gotham_*.parquet, laboratorio). CARPETA_SALIDA: la de ejecutar.sh.
Solo lee. Usa el entorno del backend.
"""
import re
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

FONDO = ("Otros equipos (fondo)", "PC Windows (fondo)", "Portátil de captura (fondo)")
LINEA = re.compile(r"^(\S+)\s+\[\*\*\] \[(\d+:\d+):\d+\] (.*?) \[\*\*\].*?\[Priority: (\d)\]")
# Avisos sobre paquetes dañados o recortados por la propia captura.
RUIDO = "invalid checksum|header length|Ethertype"


def cargar(carpeta: Path) -> dict:
    d = {}
    for f in sorted(carpeta.glob("flujos_*.parquet")):
        x = pd.read_parquet(f)
        x["disp"] = x.dispositivo.fillna("?").astype(str)
        x["s"] = (x.ts - x.ts.min()).dt.total_seconds()
        d[f.stem[7:]] = x
    return d


def lotes(d, prob=0.5, pct=50, ventana=30, minimo=1):
    m = (d.p_rf >= prob) | (d.p_lgb >= prob)
    g = d.assign(m=m, v=d.s // ventana).groupby(["disp", "v"]).m.agg(["sum", "size"]).reset_index()
    g["alerta"] = (g["sum"] >= minimo) & (100 * g["sum"] / g["size"] >= pct)
    return g


def umbrales(D, casas, benigno, ataques) -> None:
    horas = sum(D[k].s.max() for k in casas) / 3600
    print(f"Umbrales de la plataforma. Casas: {horas:.1f} h.\n"
          f"{'':24}{'IoT, falsas/h':>14}{'todos, falsas/h':>17}{'lab, falsas':>13}{'ataques':>9}")
    pruebas = [("% del lote", "pct", (10, 25, 40, 50, 60, 75, 90)), ("probabilidad", "prob", (.3, .4, .5, .6, .7, .8, .9)),
               ("ventana (s)", "ventana", (10, 15, 30, 60, 120)), ("mín. conexiones", "minimo", (1, 2, 3, 5))]
    actual = {"pct": 50, "prob": .5, "ventana": 30, "minimo": 1}
    for nombre, clave, valores in pruebas:
        for v in valores:
            k = {clave: v}
            h = pd.concat([lotes(D[c], **k) for c in casas])
            lab = sum(int(lotes(D[c], **k).alerta.sum()) for c in benigno)
            det = sum(bool(lotes(D[c], **k).alerta.any()) for c in ataques)
            print(f"{nombre + ' ' + str(v):22}{'<-' if actual[clave] == v else '  '}{h[~h.disp.isin(FONDO)].alerta.sum() / horas:14.1f}"
                  f"{h.alerta.sum() / horas:17.1f}{lab:13}{det:>7}/{len(ataques)}")


def avisos(archivo: Path) -> pd.DataFrame:
    filas = [(pd.to_datetime(m[1], format="%m/%d/%Y-%H:%M:%S.%f"), m[3], int(m[4]))
             for l in archivo.open(errors="replace") if (m := LINEA.match(l))]
    return pd.DataFrame(filas, columns=["t", "aviso", "prioridad"])


def ventanas(a: pd.DataFrame) -> int:
    return a.t.dt.floor("30s").nunique() if len(a) else 0


def herramientas(salida: Path, D, grupos) -> None:
    for pasada in ("fabrica", "interno"):
        print(f"\nSuricata, pasada «{pasada}»: ventanas de 30 s con avisos")
        for grupo, claves in grupos.items():
            for k in claves:
                n = k.split("_", 1)[1].replace(" ", "_")
                a = avisos(salida / pasada / n / "fast.log")
                utiles = a[~a.aviso.str.contains(RUIDO)] if len(a) else a
                print(f"  {grupo:8}{n:22} prioridad 1-2: {ventanas(a[a.prioridad <= 2]):4}   todas: {ventanas(utiles):4}  "
                      + "; ".join(f"{m} ({c})" for m, c in Counter(utiles.aviso).most_common(2)))
    print("\nZeek (notice.log)")
    for grupo, claves in grupos.items():
        for k in claves:
            n = k.split("_", 1)[1].replace(" ", "_")
            f = salida / "zeek" / n / "notice.log"
            L = [l.split("\t") for l in f.open()] if f.exists() else []
            i = next((l.index("note") - 1 for l in L if l[0] == "#fields"), 0)
            c = Counter(l[i] for l in L if not l[0].startswith("#") and not l[i].startswith("CaptureLoss"))
            if c:
                print(f"  {grupo:8}{n:22} {dict(c)}")


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    D = cargar(Path(sys.argv[1]))
    casas = [k for k in D if k.startswith("hogar")]
    benigno = [k for k in D if k.startswith("gotham") and not D[k].gt_l1.any()]
    ataques = [k for k in D if k.startswith("gotham") and D[k].gt_l1.any()]
    umbrales(D, casas, benigno, ataques)
    herramientas(Path(sys.argv[2]), D, {"casa": casas, "normal": benigno, "ataque": ataques})


if __name__ == "__main__":
    main()

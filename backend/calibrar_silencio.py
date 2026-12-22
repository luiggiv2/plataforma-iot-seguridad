#!/usr/bin/env python3
"""Mide la regla que calla una alerta tras responder «falsa alarma».

    python calibrar_silencio.py CARPETA

CARPETA contiene flujos ya analizados por el modelo: flujos_hogar_*.parquet (casas, sin
ataques) y flujos_gotham_*.parquet (ataques de laboratorio). No se distribuyen: las
capturas de las casas son privadas. Solo lee.

Repite lo que hace la plataforma: lotes de 30 s por aparato, alerta si la mitad o más de
las conexiones son sospechosas, y tipo de ataque más frecuente del lote. Después cuenta:
- repeticiones: avisos que la casa vuelve a recibir tras marcar el primero;
- ataques: cada falsa alarma real se cruza con cada ataque del mismo tipo que llegue
  durante el silencio, y se mira si avisa. Las parejas no son independientes.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from app.services.incidentes import FACTOR, PASOS, PISO

RECHAZO = json.loads((Path(__file__).parents[1] / "Datasets_IoT/output_v4/runs/final_v4c_20261130/thresholds.json")
                     .read_text())["l2_family"]["rechazo_prob_maxima"]
LOTE = 30          # segundos
INTENSO = 10       # conexiones sospechosas por lote
NUNCA = 10 ** 9
HOGAR_B = ("8", "9")


def alertas(archivo: Path) -> pd.DataFrame:
    d = pd.read_parquet(archivo)
    d["aparato"] = d.dispositivo.fillna("?").astype(str)
    d["lote"] = ((d.ts - d.ts.min()).dt.total_seconds() // LOTE).astype(int)
    d["tipo"] = np.where(d.l2_pmax < RECHAZO, "Ataque desconocido", d.l2_pred)
    filas = []
    for (aparato, lote), g in d.groupby(["aparato", "lote"]):
        m = g[g.is_malicious.astype(bool)]
        if len(m) and len(m) / len(g) >= 0.5:
            filas.append((aparato, lote, len(m), m.tipo.mode()[0], int(g.gt_l1.max())))
    return pd.DataFrame(filas, columns=["aparato", "lote", "n", "tipo", "ataque"])


def repeticiones(serie, factor: float, piso: int, pasos) -> int:
    """La casa responde «falsa alarma» a cada aviso en cuanto llega."""
    avisos = marcas = ref = 0
    hasta = ultima = -NUNCA
    for lote, n in serie:
        if lote <= hasta and n <= max(piso, factor * ref):
            continue
        avisos += 1
        ref = max(ref, n)
        if lote - ultima >= PASOS[0] * 3600 / LOTE:
            marcas, ultima = marcas + 1, lote
        hasta = lote + pasos[min(marcas, len(pasos)) - 1] * 3600 / LOTE
    return avisos - 1


def main() -> None:
    carpeta = Path(sys.argv[1]) if len(sys.argv) == 2 else sys.exit(__doc__)
    casas = {"A": [], "B": []}
    for f in sorted(carpeta.glob("flujos_hogar_*.parquet")):
        for (_, tipo), g in alertas(f).groupby(["aparato", "tipo"]):
            casas["B" if f.stem[-1] in HOGAR_B else "A"].append((tipo, list(zip(g.lote, g.n))))
    ataques = [(tipo, int(g.n.max())) for f in sorted(carpeta.glob("flujos_gotham_*.parquet"))
               for tipo, g in alertas(f).query("ataque == 1").groupby("tipo")]
    print("ataques (tipo, máximo de conexiones sospechosas por lote):", ataques)
    print(f"\n{'regla':34}{'repeticiones':>16}{'intensos que avisan':>24}{'leves que avisan':>20}")
    reglas = [("sin silencio", 0, 0, [-1]), ("callar todo, 24 h", NUNCA, 0, [24])]
    reglas += [(f"más de x{k}, mínimo {p}, 24 h", k, p, [24]) for k in (1, 1.5, 2, 3) for p in (1, 3, 5)]
    reglas += [(f"ELEGIDA: x{FACTOR}, mínimo {PISO}, por pasos", FACTOR, PISO, PASOS)]
    for nombre, k, p, pasos in reglas:
        rep, fuerte, leve = [], [], []
        for series in casas.values():
            rep.append(str(sum(repeticiones(s, k, p, pasos) for _, s in series)))
            for destino, elegir in ((fuerte, lambda n: n >= INTENSO), (leve, lambda n: n < INTENSO)):
                r = [n > max(p, k * s[0][1]) for t, s in series for ta, n in ataques if ta == t and elegir(n)]
                destino.append(f"{sum(r)}/{len(r)}")
        print(f"{nombre:34}{' y '.join(rep):>16}{' y '.join(fuerte):>24}{' y '.join(leve):>20}")
    print("\nEn cada columna, casa A y casa B.")


if __name__ == "__main__":
    main()

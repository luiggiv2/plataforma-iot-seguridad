"""
`group_id`: la unidad indivisible de la partición. NUNCA usa `Label` ni `Detailed_Label`.

  IoT-23          captura CTU (nombre de archivo), sin subdividir.
  CICIoT2023      archivo + ventana de 5 min (el archivo es una exportación por familia).
                  Es la agrupación más débil: ventanas contiguas del mismo ataque se parecen.
  CIC-UNSW-NB15   sesión temporal (pausas > 300 s, límites globales) + ventana de 15 min.

Las expresiones son SQL de DuckDB sobre una columna `ts` (TIMESTAMP). Las funciones
pandas equivalentes sirven para las pruebas.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

TS_FORMATS = ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %I:%M:%S %p")
FORBIDDEN_IN_GROUP = ("Label", "Detailed_Label", "label_raw", "detailed_raw", "l1", "l2_family", "l2_fine")


def sql_timestamp(col: str = '"Timestamp"') -> str:
    fmts = ", ".join(f"'{f}'" for f in TS_FORMATS)
    return f"try_strptime(trim({col}), [{fmts}])"


def _lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def sql_group_id(dataset: str, stem: str, strategy: str, window_minutes: int | None,
                 boundaries: list[str] | None = None) -> str:
    """Expresión SQL del `group_id`. `boundaries`: inicios de sesión (ISO) para session_window."""
    base = _lit(f"{dataset}|{stem}")
    if strategy == "capture":
        return base
    stamp = (f"COALESCE(strftime(time_bucket(INTERVAL '{int(window_minutes)} minutes', ts), "
             f"'%Y%m%dT%H%M'), 'NOTS')")
    if strategy == "file_window":
        return f"{base} || '|' || {stamp}"
    if strategy == "session_window":
        if not boundaries:
            raise ValueError("session_window necesita los límites globales de sesión")
        terms = " + ".join(f"(ts >= TIMESTAMP {_lit(b)})::INT" for b in boundaries)
        sess = f"COALESCE(CAST(({terms}) - 1 AS VARCHAR), 'NA')"
        return f"{_lit(dataset + '|s')} || {sess} || '|' || {stamp}"
    raise ValueError(f"Estrategia de agrupación desconocida: {strategy}")


def sql_capture_id(dataset: str, stem: str, strategy: str, group_expr: str) -> str:
    """Solo `capture` tiene un identificador de captura real; en el resto capture_id = group_id."""
    return _lit(f"{dataset}|{stem}") if strategy == "capture" else group_expr


def session_boundaries(ts: pd.Series, gap_seconds: int = 300) -> np.ndarray:
    """Inicios de sesión calculados sobre la serie COMPLETA (corrección 4 de v3)."""
    order = ts.dropna().sort_values()
    if order.empty:
        return np.array([], dtype="datetime64[ns]")
    breaks = order.diff().dt.total_seconds().fillna(0) > gap_seconds
    return order[breaks.to_numpy() | (np.arange(len(order)) == 0)].to_numpy()


def sql_session_boundaries(csv_path: str, gap_seconds: int = 300, relation: str | None = None) -> str:
    p = csv_path.replace("'", "''")
    rel = relation or f"read_csv('{p}', all_varchar=true, header=true)"
    return f"""
    WITH t AS (SELECT {sql_timestamp()} AS ts
               FROM {rel}),
         o AS (SELECT ts, lag(ts) OVER (ORDER BY ts) AS prev FROM t WHERE ts IS NOT NULL)
    SELECT strftime(ts, '%Y-%m-%d %H:%M:%S') FROM o
    WHERE prev IS NULL OR epoch(ts) - epoch(prev) > {int(gap_seconds)} ORDER BY ts"""

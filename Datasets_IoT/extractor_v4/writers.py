"""Salida incremental en CSV y Parquet (zstd), y JSON lateral.

Los archivos se escriben con sufijo ``.partial`` y se renombran al cerrar, de
modo que un archivo con su nombre definitivo siempre esta completo (lo usa la
reextraccion reanudable). En vivo se escribe directamente (``atomic=False``)
para que otro proceso pueda leer el CSV mientras crece.
"""
from __future__ import annotations

import csv
import json
import os

_PA_TYPES = None


def _pa():
    global _PA_TYPES
    import pyarrow as pa
    import pyarrow.parquet as pq
    if _PA_TYPES is None:
        _PA_TYPES = {"int": pa.int64(), "float": pa.float64(), "str": pa.string()}
    return pa, pq


class RowSink:
    def __init__(self, out_base: str, columns: list[str], dtypes: dict[str, str],
                 formats=("csv", "parquet"), atomic: bool = True, jsonl_stream=None):
        self.columns = list(columns)
        self.ncol = len(self.columns)
        self.dtypes = dtypes
        self.formats = tuple(formats)
        self.atomic = atomic
        self.rows_written = 0
        self.paths: dict[str, str] = {}
        self._csv_f = self._csv_w = None
        self._pq = None
        self._jsonl = jsonl_stream
        suffix = ".partial" if atomic else ""
        os.makedirs(os.path.dirname(os.path.abspath(out_base)), exist_ok=True)
        for fmt in self.formats:
            if fmt not in ("csv", "parquet"):
                raise ValueError(f"formato no soportado: {fmt}")
            self.paths[fmt] = f"{out_base}.{fmt}"
        if "csv" in self.formats:
            self._csv_f = open(self.paths["csv"] + suffix, "w", newline="", encoding="utf-8")
            self._csv_w = csv.writer(self._csv_f)
            self._csv_w.writerow(self.columns)
        if "parquet" in self.formats:
            pa, pq = _pa()
            self._schema = pa.schema([(c, _PA_TYPES[dtypes[c]]) for c in self.columns])
            self._pq = pq.ParquetWriter(self.paths["parquet"] + suffix, self._schema, compression="zstd")

    def write(self, rows: list) -> None:
        if not rows:
            return
        ncol = self.ncol
        if len(rows[0]) != ncol:
            rows = [r[:ncol] for r in rows]
        if self._csv_w is not None:
            self._csv_w.writerows(rows)
        if self._pq is not None:
            pa, _ = _pa()
            cols = list(zip(*rows))
            arrays = [pa.array(col, type=f.type) for col, f in zip(cols, self._schema)]
            self._pq.write_table(pa.Table.from_arrays(arrays, schema=self._schema))
        if self._jsonl is not None:
            names = self.columns
            for r in rows:
                self._jsonl.write(json.dumps(dict(zip(names, r)), ensure_ascii=False) + "\n")
            self._jsonl.flush()
        self.rows_written += len(rows)

    def flush(self) -> None:
        if self._csv_f is not None:
            self._csv_f.flush()

    def close(self) -> dict[str, str]:
        if self._csv_f is not None:
            self._csv_f.close()
            self._csv_f = None
        if self._pq is not None:
            self._pq.close()
            self._pq = None
        if self.atomic:
            for p in self.paths.values():
                if os.path.exists(p + ".partial"):
                    os.replace(p + ".partial", p)
        return dict(self.paths)


def write_json(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, default=str)
        f.write("\n")
    os.replace(tmp, path)

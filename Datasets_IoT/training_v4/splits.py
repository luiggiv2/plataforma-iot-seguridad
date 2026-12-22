"""
Partición 70/15/15 por grupos, con el test sellado.

ES UNA PARTICIÓN NUEVA (`split_v4a_20261115`, semilla 20261115). El holdout de v3 está
consumido y no se reutiliza: ni su semilla, ni su asignación, ni sus métricas.

Unidad de asignación: el COMPONENTE, uno o más `group_id` unidos porque comparten al
menos una observación idéntica (`obs_hash`; p. ej. `IoT-23/telnet.csv` es un subconjunto
de otra captura). La firma de características NO une grupos: es solo diagnóstico
(corrección 3 de v3).

Asignación: el greedy multiobjetivo de `assignment_v3` con dos cambios: las clases del
coste son (dataset, L1, familia), para que cada fuente conserve su benigno y cada una de
sus familias en las tres particiones, y el tamaño se mide en vectores únicos por celda
(lo que de verdad se entrena) además de en filas.

Papel de cada partición
-----------------------
train       ajuste de modelos e imputador.
validation  early stopping, calibración y umbrales. Nada más.
test        sellado con SHA-256. El pipeline no lo lee; `open_sealed_test` deja un
            centinela de consumo la única vez que se abra.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import cache, guard, taxonomy, uniq

SPLIT_ID = "split_v4a_20261115"
SPLIT_SEED = 20261115
TARGETS = {"train": 0.70, "validation": 0.15, "test": 0.15}
PARTITIONS = ("train", "validation", "test")
WEIGHTS = {"unique": 1.00, "rows": 0.30, "groups": 0.80, "dataset_unique": 0.60,
           "dataset_groups": 0.40, "class_unique": 0.70, "captures": 0.50, "benign_only": 0.50}
CAPTURE_DATASETS = ("IoT-23",)   # fuentes cuyo grupo es una captura real
GROUP_SHARE_TOLERANCE = 0.10
# Sello v2 (2026-11-30): la suma de control de cada grupo incluye las etiquetas (antes solo las
# características: un cambio de etiquetas en el test no alteraba el sello) y, al abrir el test, se
# recalcula desde la caché (antes solo se comparaba con groups.parquet).
SEAL_VERSION = 2
CHECKSUM_SQL = ("CAST(bit_xor(hash(feat_hash, l1, l2_family, l2_fine)) AS VARCHAR) || ':' || "
                "CAST(sum(n_rows) AS VARCHAR)")


class SplitError(RuntimeError):
    """Comprobación bloqueante incumplida. Aborta antes de entrenar."""


class SealedTestError(RuntimeError):
    """Intento de leer el test sellado sin abrirlo de forma explícita."""


# ── Componentes ──────────────────────────────────────────────────────────────

class UnionFind:
    def __init__(self):
        self.p: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            lo, hi = sorted((ra, rb))
            self.p[hi] = lo


def build_components(group_ids: list[str], shared: list[list[str]]) -> dict[str, str]:
    """`shared`: listas de grupos que comparten una observación. Devuelve grupo -> componente."""
    uf = UnionFind()
    for g in group_ids:
        uf.find(g)
    for lst in shared:
        for g in lst[1:]:
            uf.union(lst[0], g)
    return {g: uf.find(g) for g in group_ids}


def shared_observation_groups(con, rows_src: str) -> list[dict]:
    """Conjuntos de grupos que comparten observaciones idénticas, con cuántas comparten."""
    con.execute(f"""CREATE OR REPLACE TEMP TABLE dup_obs AS
        SELECT obs_hash FROM {rows_src} WHERE l1 >= 0
        GROUP BY obs_hash HAVING min(hash(group_id)) <> max(hash(group_id))""")
    res = con.execute(f"""
        SELECT gl, count(*) AS n_obs FROM (
            SELECT r.obs_hash, list_sort(list(DISTINCT r.group_id)) AS gl
            FROM {rows_src} r SEMI JOIN dup_obs d ON r.obs_hash = d.obs_hash
            WHERE r.l1 >= 0 GROUP BY r.obs_hash)
        GROUP BY gl ORDER BY n_obs DESC""").fetchall()
    return [{"groups": list(r[0]), "n_obs": int(r[1])} for r in res]


# ── Asignación (adaptada de assignment_v3) ───────────────────────────────────

def _tiebreak(key: str, seed: int) -> str:
    return hashlib.sha256(f"{seed}:{key}".encode()).hexdigest()


def components_table(groups: pd.DataFrame, comp_map: dict[str, str]) -> pd.DataFrame:
    """
    `groups`: una fila por (group_id, dataset, capture_id, class_key) con n_unique y n_rows.
    `class_key` = dataset|l1|familia. Devuelve una fila por componente.
    """
    g = groups.copy()
    g["component_id"] = g["group_id"].map(comp_map)
    if g["component_id"].isna().any():
        raise SplitError("Hay grupos sin componente")
    parts = [
        g.groupby("component_id")["n_unique"].sum().rename("unique"),
        g.groupby("component_id")["n_rows"].sum().rename("rows"),
        g.groupby("component_id")["group_id"].nunique().rename("n_groups"),
        g.groupby(["component_id", "dataset"])["n_unique"].sum().unstack(fill_value=0).add_prefix("dsu|"),
        g.groupby(["component_id", "dataset"])["group_id"].nunique().unstack(fill_value=0).add_prefix("dsg|"),
        g.groupby(["component_id", "class_key"])["n_unique"].sum().unstack(fill_value=0).add_prefix("cls|"),
        g[g["dataset"].isin(CAPTURE_DATASETS)].groupby("component_id")["capture_id"].nunique().rename("captures"),
    ]
    comp = pd.concat(parts, axis=1).fillna(0)
    # Componentes solo benignos (capturas de dispositivos sanos): se reparten entre las
    # tres particiones para que validación y test no tengan únicamente el benigno que
    # aparece dentro de capturas de malware.
    l1 = g["class_key"].str.split("|").str[1]
    mal = g[l1 == "1"].groupby("component_id")["n_unique"].sum().reindex(comp.index).fillna(0)
    ds = g.groupby("component_id")["dataset"].first().reindex(comp.index)
    for d in sorted(g["dataset"].unique()):
        comp[f"bo|{d}"] = ((mal == 0) & (ds == d)).astype(float)
    comp.index.name = "component_id"
    return comp.reset_index()


def _families(comp: pd.DataFrame) -> dict[str, list[str]]:
    return {
        "unique": ["unique"], "rows": ["rows"], "groups": ["n_groups"],
        "dataset_unique": [c for c in comp.columns if c.startswith("dsu|")],
        "dataset_groups": [c for c in comp.columns if c.startswith("dsg|")],
        "class_unique": [c for c in comp.columns if c.startswith("cls|")],
        "captures": ["captures"],
        "benign_only": [c for c in comp.columns if c.startswith("bo|")],
    }


def _metric_dataset(metric: str) -> str | None:
    """Dataset al que pertenece una métrica de la asignación (None si es global)."""
    if metric == "captures":
        return CAPTURE_DATASETS[0]
    for prefix in ("dsu|", "dsg|", "bo|", "cls|"):
        if metric.startswith(prefix):
            return metric[len(prefix):].split("|")[0]
    return None


def target_fractions(metrics: list[str], targets_by_dataset: dict | None = None) -> np.ndarray:
    """Matriz (partición x métrica) de proporciones objetivo. Por defecto TARGETS para todo;
    `targets_by_dataset` cambia las de las métricas propias de un dataset (p. ej. IoT-23 60/20/20)."""
    tbd = targets_by_dataset or {}
    for d, t in tbd.items():
        if set(t) != set(PARTITIONS) or abs(sum(t.values()) - 1.0) > 1e-9:
            raise SplitError(f"Proporciones de {d} inválidas: {t}")
    cols = []
    for m in metrics:
        t = tbd.get(_metric_dataset(m), TARGETS)
        cols.append([t[p] for p in PARTITIONS])
    return np.array(cols, dtype=np.float64).T


def assign(comp: pd.DataFrame, seed: int = SPLIT_SEED, targets_by_dataset: dict | None = None) -> pd.DataFrame:
    """Greedy multiobjetivo determinista: nada depende del orden de lectura del disco."""
    fam = _families(comp)
    metrics = [c for cols in fam.values() for c in cols]
    wvec = np.array([WEIGHTS[f] for f, cols in fam.items() for _ in cols])
    M = comp[metrics].to_numpy(dtype=np.float64)
    totals = M.sum(axis=0)
    ok = totals > 0
    target = target_fractions(metrics, targets_by_dataset) * totals[None, :]
    cls_cols = fam["class_unique"]
    share = comp[cls_cols].div(comp[cls_cols].sum().replace(0, np.nan), axis=1)
    rare = share.max(axis=1).fillna(0.0).to_numpy()
    tie = comp["component_id"].map(lambda k: _tiebreak(k, seed)).to_numpy()
    order = sorted(range(len(comp)), key=lambda i: (-rare[i], -M[i, 0], tie[i]))
    state = np.zeros((len(PARTITIONS), len(metrics)))
    out = [None] * len(comp)
    for i in order:
        best, best_cost = None, None
        for pi in range(len(PARTITIONS)):
            state[pi] += M[i]
            cost = float((wvec[ok] * np.abs(state[:, ok] - target[:, ok]) / totals[ok]).sum())
            state[pi] -= M[i]
            if best_cost is None or cost < best_cost - 1e-15:
                best, best_cost = pi, cost
        state[best] += M[i]
        out[i] = PARTITIONS[best]
    res = comp.copy()
    res["partition"] = out
    return res


def repair_class_presence(assigned: pd.DataFrame, min_components: int = 3) -> tuple[pd.DataFrame, list[dict], dict]:
    """
    Toda clase (dataset, L1, familia) con al menos `min_components` componentes debe
    estar en las TRES particiones. Las que tienen 2 deben estar en train y validation;
    las de 1, en train. Se mueve el componente más pequeño que la aporte.
    """
    out = assigned.copy()
    moves: list[dict] = []
    cls_cols = [c for c in out.columns if c.startswith("cls|")]
    n_comp = {c: int((out[c] > 0).sum()) for c in cls_cols}
    required = {c: (PARTITIONS if n_comp[c] >= min_components else PARTITIONS[:max(1, min(n_comp[c], 2))])
                for c in cls_cols}

    def present(df, col, p):
        return df.loc[df.partition == p, col].sum() > 0

    for col in sorted(cls_cols, key=lambda c: n_comp[c]):
        for _ in range(6):
            missing = [p for p in required[col] if not present(out, col, p)]
            if not missing:
                break
            target = missing[0]
            donors = sorted(PARTITIONS, key=lambda p: -int(((out.partition == p) & (out[col] > 0)).sum()))
            moved = False
            for donor in donors:
                cands = out[(out.partition == donor) & (out[col] > 0)].sort_values(["unique", "component_id"])
                if donor in required[col] and len(cands) <= 1:
                    continue
                for _, cand in cands.iterrows():
                    probe = out.copy()
                    probe.loc[probe.component_id == cand.component_id, "partition"] = target
                    broke = any(present(out, oc, p) and not present(probe, oc, p)
                                for oc in cls_cols if cand[oc] > 0 for p in required[oc])
                    if not broke:
                        out = probe
                        moves.append({"class": col[4:], "component_id": cand.component_id, "from": donor,
                                      "to": target, "unique": int(cand["unique"])})
                        moved = True
                        break
                if moved:
                    break
            if not moved:
                break
    presence = {c[4:]: {"n_components": n_comp[c], "required": list(required[c]),
                        "present": [p for p in PARTITIONS if present(out, c, p)]} for c in cls_cols}
    return out, moves, presence


# ── Verificación y sello ─────────────────────────────────────────────────────

def verify(groups_assigned: pd.DataFrame, shared: list[dict]) -> dict:
    """Comprobaciones bloqueantes. `groups_assigned`: group_id, capture_id, partition."""
    report: dict = {"checks": {}, "failures": []}

    def check(name, ok, detail):
        report["checks"][name] = {"ok": bool(ok), "detail": detail}
        if not ok:
            report["failures"].append(name)

    ga = groups_assigned.drop_duplicates(["group_id", "partition"])
    per_group = ga.groupby("group_id")["partition"].nunique()
    check("cero_group_id_en_dos_particiones", int((per_group > 1).sum()) == 0, int((per_group > 1).sum()))
    per_cap = ga.groupby("capture_id")["partition"].nunique()
    check("cero_capture_id_en_dos_particiones", int((per_cap > 1).sum()) == 0, int((per_cap > 1).sum()))
    part = dict(zip(ga.group_id, ga.partition))
    crossing = sum(s["n_obs"] for s in shared if len({part.get(g) for g in s["groups"]}) > 1)
    check("cero_observaciones_en_dos_particiones", crossing == 0, int(crossing))
    check("las_tres_particiones_existen", set(ga.partition) == set(PARTITIONS), sorted(set(ga.partition)))
    if report["failures"]:
        raise SplitError(f"Partición inválida: {report['failures']} -> {report['checks']}")
    return report


def seal_digest(test_groups: pd.DataFrame) -> str:
    """SHA-256 del contenido del test: grupos, tamaños y suma de control de sus vectores."""
    rows = sorted((str(r.group_id), int(r.n_rows), int(r.n_unique), str(r.checksum))
                  for r in test_groups.itertuples())
    return hashlib.sha256(json.dumps(rows, ensure_ascii=False).encode()).hexdigest()


def split_dir(output_root: Path, split_id: str = SPLIT_ID) -> Path:
    return Path(output_root) / "splits" / split_id


def load_assignment(output_root: Path, split_id: str = SPLIT_ID) -> pd.DataFrame:
    return pd.read_parquet(split_dir(output_root, split_id) / "groups.parquet")


def partition_groups(output_root: Path, partition: str, split_id: str = SPLIT_ID,
                     allow_test: bool = False) -> list[str]:
    """Grupos de una partición. `test` exige abrir el sello de forma explícita."""
    if partition == "test" and not allow_test:
        raise SealedTestError("El test está sellado. Use open_sealed_test(); el pipeline de "
                              "entrenamiento, muestreo y curva de escala no lo lee.")
    g = load_assignment(output_root, split_id)
    return sorted(g.loc[g.partition == partition, "group_id"].unique())


def cache_test_digest(cache_root: Path, test_groups: list[str]) -> str:
    """Sello recalculado desde la caché de únicos actual (características, etiquetas y tamaños)."""
    import duckdb
    con = duckdb.connect()
    con.execute("CREATE TEMP TABLE tg(group_id VARCHAR)")
    con.execute("INSERT INTO tg SELECT unnest(?)", [list(test_groups)])
    t = con.execute(f"""SELECT group_id, sum(n_rows) AS n_rows, count(*) AS n_unique, {CHECKSUM_SQL} AS checksum
                        FROM {uniq.sql_source(Path(cache_root))} u SEMI JOIN tg USING (group_id)
                        GROUP BY group_id""").fetchdf()
    return seal_digest(t)


def open_sealed_test(output_root: Path, reason: str, split_id: str = SPLIT_ID) -> list[str]:
    """Verifica el sello contra la partición y contra la caché, deja el centinela de consumo y devuelve
    los grupos de test. Un solo uso."""
    d = split_dir(output_root, split_id)
    sentinel = guard.assert_writable(d / "TEST_CONSUMED.json")
    if sentinel.exists():
        raise SealedTestError(f"El test de {split_id} ya se consumió: {sentinel.read_text()}")
    seal = json.loads((d / "test_seal.json").read_text())
    if int(seal.get("seal_version", 1)) < SEAL_VERSION:
        raise SealedTestError(f"El sello de {split_id} es v{seal.get('seal_version', 1)} y no cubre las etiquetas; "
                              "vuelva a sellar la partición (split --force, sin entrenar de nuevo) antes de abrirla.")
    g = load_assignment(output_root, split_id)
    t = g[g.partition == "test"].groupby("group_id", as_index=False).agg(
        n_rows=("n_rows", "sum"), n_unique=("n_unique", "sum"), checksum=("checksum", "first"))
    if seal_digest(t) != seal["sha256"]:
        raise SealedTestError("El sello del test no coincide: la partición fue alterada.")
    cache_root = json.loads((d / "split_report.json").read_text())["cache_root"]
    if cache_test_digest(Path(cache_root), sorted(t.group_id)) != seal["sha256"]:
        raise SealedTestError(f"El contenido del test en la caché ({cache_root}) cambió desde el sello.")
    guard.safe_write_text(sentinel, json.dumps({"opened": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": reason}))
    return sorted(t.group_id)


# ── Etapa ────────────────────────────────────────────────────────────────────

def pinned_partition(groups: pd.DataFrame, output_root: Path, pin_from: str) -> pd.Series:
    """Partición de cada grupo copiada de `pin_from` (mismos grupos exactos; su test no puede estar consumido)."""
    src = split_dir(output_root, pin_from)
    if (src / "TEST_CONSUMED.json").exists():
        raise SealedTestError(f"No se puede fijar la partición de {pin_from}: su test ya se consumió.")
    prev = load_assignment(output_root, pin_from).drop_duplicates("group_id").set_index("group_id")["partition"]
    now, before = set(groups.group_id), set(prev.index)
    if now != before:
        raise SplitError(f"La partición {pin_from} no tiene los mismos grupos: {len(now - before)} nuevos, "
                         f"{len(before - now)} ausentes")
    return groups.group_id.map(prev)


def run(cache_root: Path, output_root: Path, threads: int = 6, memory_limit: str = "4GB",
        log=print, force: bool = False, split_id: str = SPLIT_ID, seed: int = SPLIT_SEED,
        targets_by_dataset: dict | None = None, pin_from: str | None = None) -> dict:
    """Partición nueva con sello. `pin_from`: copia la asignación de grupos de otra partición (p. ej. tras
    corregir etiquetas: mismas capturas en cada partición, sello nuevo porque cambió el contenido)."""
    d = guard.safe_mkdir(split_dir(output_root, split_id))
    if (d / "test_seal.json").exists() and not force:
        log(f"split: {split_id} ya existe y está sellado; no se recalcula (use --force solo antes de entrenar)")
        return json.loads((d / "split_report.json").read_text())
    if (d / "TEST_CONSUMED.json").exists():
        raise SealedTestError("No se puede recalcular una partición cuyo test ya se consumió.")
    if pin_from and targets_by_dataset:
        raise SplitError("Con una partición fijada no se aplican proporciones objetivo")
    con = cache.connect(Path(cache_root) / "tmp", threads, memory_limit)
    U = uniq.sql_source(cache_root)
    R = "read_parquet([" + ", ".join("'" + cache._sq(g) + "'" for g in cache.rows_glob(cache_root)) + "])"
    t0 = time.time()
    groups = con.execute(f"""
        SELECT group_id, dataset, any_value(capture_id) AS capture_id,
               dataset || '|' || l1 || '|' || l2_family AS class_key,
               count(*) AS n_unique, sum(n_rows) AS n_rows FROM {U}
        GROUP BY group_id, dataset, l1, l2_family""").fetchdf()
    checks = con.execute(f"SELECT group_id, {CHECKSUM_SQL} AS checksum FROM {U} GROUP BY group_id").fetchdf()
    log(f"split: {groups.group_id.nunique():,} grupos ({time.time() - t0:.0f} s); buscando observaciones compartidas")
    shared = shared_observation_groups(con, R)
    comp_map = build_components(sorted(groups.group_id.unique()), [s["groups"] for s in shared])
    comp = components_table(groups, comp_map)
    log(f"split: {len(comp):,} componentes; {len(shared)} conjuntos de grupos comparten "
        f"{sum(s['n_obs'] for s in shared):,} observaciones ({time.time() - t0:.0f} s)")
    groups["component_id"] = groups.group_id.map(comp_map)
    if pin_from:
        groups["partition"] = pinned_partition(groups, output_root, pin_from)
        moves = []
        presence = {ck: {"present": [p for p in PARTITIONS if p in set(g.partition)]}
                    for ck, g in groups.groupby("class_key")}
        log(f"split: asignación de grupos copiada de {pin_from}")
    else:
        assigned, moves, presence = repair_class_presence(assign(comp, seed, targets_by_dataset))
        part = dict(zip(assigned.component_id, assigned.partition))
        groups["partition"] = groups.component_id.map(part)
    groups = groups.merge(checks, on="group_id")
    report = verify(groups[["group_id", "capture_id", "partition"]], shared)

    tot_g = groups.group_id.nunique()
    share = {p: groups.loc[groups.partition == p, "group_id"].nunique() / tot_g for p in PARTITIONS}
    dev = max(abs(share[p] - TARGETS[p]) for p in PARTITIONS)
    report["checks"]["proporcion_de_grupos"] = {"ok": bool(dev <= GROUP_SHARE_TOLERANCE),
                                                "detail": {p: round(share[p], 4) for p in PARTITIONS}}
    by = groups.assign(l1=groups.class_key.str.split("|").str[1], family=groups.class_key.str.split("|").str[2])
    table = (by.groupby(["dataset", "l1", "family", "partition"])
             .agg(n_unique=("n_unique", "sum"), n_rows=("n_rows", "sum"), n_groups=("group_id", "nunique"))
             .reset_index())
    tot = by.groupby("partition").agg(n_unique=("n_unique", "sum"), n_rows=("n_rows", "sum"),
                                      n_groups=("group_id", "nunique"))
    test = groups[groups.partition == "test"].groupby("group_id", as_index=False).agg(
        n_rows=("n_rows", "sum"), n_unique=("n_unique", "sum"), checksum=("checksum", "first"))
    seal = {"split_id": split_id, "seed": seed, "seal_version": SEAL_VERSION, "sha256": seal_digest(test),
            "n_test_groups": int(len(test)),
            "n_test_rows": int(test.n_rows.sum()), "n_test_unique": int(test.n_unique.sum()),
            "sealed": time.strftime("%Y-%m-%d %H:%M:%S"),
            "declaration": (f"Misma asignación de grupos que {pin_from}; sello nuevo porque cambió el contenido "
                            "(etiquetas corregidas). Su test no se había abierto." if pin_from else
                            "Partición nueva de v4. El holdout de v3 está consumido y no se reutiliza."),
            "pinned_from": pin_from}
    rep = {
        "split_id": split_id, "seed": seed, "pinned_from": pin_from,
        "targets": TARGETS, "targets_by_dataset": targets_by_dataset or {},
        "cache_root": str(cache_root), "weights": WEIGHTS,
        "n_groups": int(tot_g), "n_components": int(len(comp)),
        "shared_observation_sets": shared[:200], "n_shared_observations": int(sum(s["n_obs"] for s in shared)),
        "totals": {p: {k: int(v) for k, v in tot.loc[p].items()} for p in PARTITIONS if p in tot.index},
        "share_unique": {p: round(float(tot.loc[p, "n_unique"] / tot.n_unique.sum()), 4) for p in tot.index},
        "share_rows": {p: round(float(tot.loc[p, "n_rows"] / tot.n_rows.sum()), 4) for p in tot.index},
        "by_dataset_class_partition": table.to_dict("records"),
        "class_presence": presence, "repair_moves": moves, "checks": report["checks"], "seal": seal,
        "not_observable_family": taxonomy.NOT_OBSERVABLE, "seconds": round(time.time() - t0, 1),
    }
    out = guard.assert_writable(d / "groups.parquet")
    groups.to_parquet(out, index=False)
    guard.safe_write_text(d / "split_report.json", json.dumps(rep, indent=1, ensure_ascii=False, default=str))
    guard.safe_write_text(d / "test_seal.json", json.dumps(seal, indent=1, ensure_ascii=False))
    guard.safe_write_text(d / "test_seal.sha256", f"{seal['sha256']}  test_groups({split_id})\n")
    log(f"split: {rep['totals']} sello {seal['sha256'][:16]}… ({rep['seconds']} s)")
    return rep

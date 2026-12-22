"""La búsqueda de umbrales por histogramas coincide con la búsqueda exhaustiva."""
import numpy as np

from training_v4 import combine, metrics


def _data(seed=0, n=600):
    rng = np.random.default_rng(seed)
    y = rng.integers(0, 2, n)
    ds = np.array(["a", "b", "c"])[rng.integers(0, 3, n)]
    q1 = np.clip(y * 0.35 + rng.random(n) * 0.65, 0, 1)
    q2 = np.clip(y * 0.25 + rng.random(n) * 0.75, 0, 1)
    return q1, q2, y, ds


def _score(pred, y, ds, crit):
    m = [metrics.binary_from_counts(metrics.binary_counts(y[ds == d], pred[ds == d])) for d in ("a", "b", "c")]
    f1 = np.mean([x["f1_macro"] for x in m])
    if crit == "f1":
        return f1, f1
    fpr, fnr = max(x["fpr"] for x in m), np.mean([x["fnr"] for x in m])
    return (-fnr if fpr <= combine.FPR_TARGET else -1.0 - fpr), f1


def test_umbral_1d_igual_que_exhaustivo():
    q1, _, y, ds = _data()
    for crit in ("f1", "fpr1"):
        best = max(combine.GRID, key=lambda t: _score(q1 >= t, y, ds, crit))
        t = combine.choose_1d(q1, y, ds, crit)
        assert np.isclose(_score(q1 >= t, y, ds, crit)[0], _score(q1 >= best, y, ds, crit)[0])


def test_umbral_or_igual_que_exhaustivo():
    q1, q2, y, ds = _data(1, 300)
    g = combine.GRID[::4]
    best = max(((a, b) for a in g for b in g), key=lambda ab: _score((q1 >= ab[0]) | (q2 >= ab[1]), y, ds, "f1"))
    a, b = combine.choose_or(q1, q2, y, ds, "f1")
    assert _score((q1 >= a) | (q2 >= b), y, ds, "f1")[0] >= _score((q1 >= best[0]) | (q2 >= best[1]), y, ds, "f1")[0] - 1e-12


def test_or_tesis_usa_probabilidad_cruda_a_05():
    p_l, p_r = np.array([0.6, 0.1, 0.4]), np.array([0.1, 0.7, 0.4])
    _, pred = combine.apply_rule("or_tesis", {}, None, None, p_l, p_r)
    assert pred.tolist() == [True, True, False]

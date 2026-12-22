"""Pruebas de la Fase 8B.2 — saneamiento de errores e integridad de artefactos.

Cubren tres bloques:
  B) ninguna excepcion interna llega al cliente, pero sigue registrandose;
  D) la integridad de los artefactos se verifica ANTES de deserializar;
  estructural) impedir la reintroduccion de `str(e)` en respuestas HTTP.

Las pruebas del frontend son **estructurales sobre el codigo fuente**: este
repositorio no tiene entorno DOM ni navegador headless, de modo que **no
demuestran ausencia de XSS en navegador**, solo que los sumideros peligrosos ya no
reciben texto variable. Asi se declara explicitamente.
"""

import ast
import hashlib
import json
import logging
import re
import uuid
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.ml.artifact_integrity import (
    ArtifactIntegrityError,
    _resolve_inside,
    load_manifest,
    verify_artifacts,
)
from app.utils.error_handling import (
    PUBLIC_ERROR_MESSAGE,
    internal_error,
    safe_error_payload,
)

BACKEND = Path(__file__).resolve().parent.parent
FRONTEND = BACKEND.parent / "frontend"
API_DIR = BACKEND / "app" / "api"
# Modelos v4-c (desde 2026-12; antes Datasets_IoT/output_v2_niveles)
MODELS_ROOT = BACKEND.parent / "Datasets_IoT" / "output_v4" / "runs" / "final_v4c_20261130"
ML_DIR = BACKEND / "app" / "ml"

#: Texto que simula un secreto, una sentencia SQL y una ruta local.
SECRETO = "pg://admin:S3CR3T_FICTICIO@localhost:5432/iot"
SQL = "SELECT * FROM alerts WHERE device_id = 42"
RUTA = "/Users/fulano/Documents/proyecto/backend/.env"
VENENO = f"{SECRETO} | {SQL} | {RUTA}"


# ─────────────────────── B · errores del backend ───────────────────────

def test_internal_error_no_filtra_secreto_sql_ni_ruta():
    exc = RuntimeError(VENENO)
    http = internal_error("listando alertas", exc)

    assert http.status_code == 500
    detail = str(http.detail)
    for fragmento in ("S3CR3T_FICTICIO", "SELECT", "FROM alerts", "/Users/", ".env"):
        assert fragmento not in detail, f"la respuesta filtra {fragmento!r}"
    assert PUBLIC_ERROR_MESSAGE in detail


def test_internal_error_incluye_identificador_uuid():
    http = internal_error("ctx", RuntimeError("x"))
    m = re.search(r"Referencia: ([0-9a-f-]{36})", str(http.detail))
    assert m, "la respuesta no incluye un identificador"
    uuid.UUID(m.group(1))  # eleva si no es un UUID valido


def test_el_log_conserva_identificador_traceback_y_detalle(caplog):
    with caplog.at_level(logging.ERROR, logger="app.utils.error_handling"):
        http = internal_error("listando alertas", RuntimeError(VENENO))

    error_id = re.search(r"Referencia: ([0-9a-f-]{36})", str(http.detail)).group(1)
    registro = caplog.text

    assert error_id in registro, "el log no permite correlacionar con la respuesta"
    assert "S3CR3T_FICTICIO" in registro, "el log perdio el detalle de diagnostico"
    assert "listando alertas" in registro
    assert "Traceback" in registro or any(r.exc_info for r in caplog.records)


def test_identificadores_distintos_en_errores_distintos():
    a = re.search(r"Referencia: (\S+)", str(internal_error("a", ValueError("1")).detail)).group(1)
    b = re.search(r"Referencia: (\S+)", str(internal_error("b", ValueError("2")).detail)).group(1)
    assert a != b


def test_mensaje_publico_estable_no_revela_la_causa():
    a = str(internal_error("x", ValueError("causa A")).detail).split("Referencia")[0]
    b = str(internal_error("x", KeyError("causa B")).detail).split("Referencia")[0]
    assert a == b, "el mensaje publico varia segun la causa"


def test_respuesta_parcial_no_expone_la_excepcion(caplog):
    with caplog.at_level(logging.ERROR, logger="app.utils.error_handling"):
        payload = safe_error_payload("formateando", RuntimeError(VENENO))

    assert "S3CR3T_FICTICIO" not in payload
    assert "SELECT" not in payload
    assert PUBLIC_ERROR_MESSAGE in payload
    assert "S3CR3T_FICTICIO" in caplog.text, "el detalle debe seguir en el log"


def test_httpexception_4xx_se_conserva_intacta():
    """El patron `except HTTPException: raise` debe preceder al generico."""
    fallos = []
    for f in sorted(API_DIR.glob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            usa_internal = any(
                isinstance(n, ast.Name) and n.id == "internal_error"
                for h in node.handlers for n in ast.walk(h)
            )
            if not usa_internal:
                continue
            nombres = [
                getattr(h.type, "id", None) for h in node.handlers if h.type is not None
            ]
            if "HTTPException" not in nombres:
                fallos.append(f"{f.name}:{node.lineno}")
    assert not fallos, f"bloques que podrian reetiquetar un 4xx como 500: {fallos}"


def test_notifications_conserva_400_sin_texto_crudo():
    src = (API_DIR / "notifications.py").read_text(encoding="utf-8")
    assert "status_code=400" in src
    assert "Tipo o prioridad inválidos" in src
    assert "{str(e)}" not in src


# ───────────────── estructural · impedir la reintroduccion ─────────────────

def test_ningun_router_devuelve_str_de_la_excepcion():
    ofensores = []
    for f in sorted(API_DIR.glob("*.py")):
        for i, linea in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if "str(e)" in linea or "repr(e)" in linea:
                ofensores.append(f"{f.name}:{i}")
    assert not ofensores, f"str(e)/repr(e) reintroducido en: {ofensores}"


def test_ningun_router_pone_la_excepcion_en_detail():
    patron = re.compile(r"detail\s*=\s*f?\"[^\"]*\{\s*e\s*[.\}]")
    ofensores = [
        f"{f.name}:{i}"
        for f in sorted(API_DIR.glob("*.py"))
        for i, l in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
        if patron.search(l)
    ]
    assert not ofensores, f"excepcion interpolada en detail: {ofensores}"


# ─────────────────── D · integridad de artefactos ───────────────────

def test_manifiesto_declara_los_diez_artefactos():
    man = load_manifest()
    assert man["manifest_schema"] == "iot_ml_artifacts/v2"
    assert man["artifact_count"] == 10
    assert len(man["artifacts"]) == 10
    for art in man["artifacts"]:
        assert len(art["sha256"]) == 64
        assert not Path(art["relative_path"]).is_absolute()


@pytest.mark.skipif(not MODELS_ROOT.is_dir(), reason="modelos no disponibles")
def test_hash_correcto_permite_verificar_los_diez():
    resueltos = verify_artifacts(MODELS_ROOT)
    assert len(resueltos) == 10
    assert all(p.is_file() for p in resueltos.values())


@pytest.mark.skipif(not MODELS_ROOT.is_dir(), reason="modelos no disponibles")
def test_hash_incorrecto_aborta(tmp_path):
    man = load_manifest()
    man["artifacts"][0]["sha256"] = "0" * 64
    p = tmp_path / "m.json"
    p.write_text(json.dumps(man), encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError, match="SHA-256 no coincide"):
        verify_artifacts(MODELS_ROOT, manifest_path=p)


@pytest.mark.skipif(not MODELS_ROOT.is_dir(), reason="modelos no disponibles")
def test_artefacto_ausente_aborta(tmp_path):
    man = load_manifest()
    man["artifacts"][0]["relative_path"] = "models/no_existe.joblib"
    p = tmp_path / "m.json"
    p.write_text(json.dumps(man), encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError, match="ausente"):
        verify_artifacts(MODELS_ROOT, manifest_path=p)


def test_traversal_y_ruta_absoluta_rechazados(tmp_path):
    (tmp_path / "sub").mkdir()
    with pytest.raises(ArtifactIntegrityError, match="traversal"):
        _resolve_inside(tmp_path, "../fuera.joblib")
    with pytest.raises(ArtifactIntegrityError, match="absoluta"):
        _resolve_inside(tmp_path, "/etc/hosts")


def test_symlink_que_sale_del_directorio_es_rechazado(tmp_path):
    fuera = tmp_path / "fuera.joblib"
    fuera.write_bytes(b"x")
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    enlace = raiz / "enlace.joblib"
    enlace.symlink_to(fuera)
    with pytest.raises(ArtifactIntegrityError):
        _resolve_inside(raiz, "enlace.joblib")


def test_manifiesto_inexistente_aborta(tmp_path):
    with pytest.raises(ArtifactIntegrityError, match="no encontrado"):
        verify_artifacts(tmp_path, manifest_path=tmp_path / "nope.json")


def test_joblib_load_no_se_invoca_si_falla_la_verificacion(monkeypatch, tmp_path):
    """Prueba central del bloque D: ningun `joblib.load` con verificacion fallida."""
    import joblib

    llamadas = []
    monkeypatch.setattr(joblib, "load", lambda *a, **k: llamadas.append(a))

    man = load_manifest()
    man["artifacts"][0]["sha256"] = "1" * 64
    p = tmp_path / "m.json"
    p.write_text(json.dumps(man), encoding="utf-8")

    with pytest.raises(ArtifactIntegrityError):
        verify_artifacts(MODELS_ROOT, manifest_path=p)

    assert llamadas == [], "se deserializo pese a fallar la verificacion"


def _fn(path, name, cls=None):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = ast.walk(tree)
    if cls:
        klass = next(n for n in nodes if isinstance(n, ast.ClassDef) and n.name == cls)
        nodes = ast.walk(klass)
    return next(n for n in nodes if isinstance(n, ast.FunctionDef) and n.name == name)


def _deserializaciones(fn):
    """Llamadas que leen un modelo: joblib.load y lgb.Booster."""
    return [n.lineno for n in ast.walk(fn)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("load", "Booster")]


def test_loader_verifica_antes_de_deserializar():
    """En `PredictorV4.__init__`, `verify_artifacts(...)` precede a cualquier carga."""
    init = _fn(ML_DIR / "predictor_v4.py", "__init__", "PredictorV4")
    linea_verify = min(
        (n.lineno for n in ast.walk(init)
         if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "verify_artifacts"),
        default=None,
    )
    cargas = _deserializaciones(init)
    assert linea_verify is not None, "PredictorV4 no verifica la integridad"
    assert cargas, "PredictorV4 no deserializa (¿cambio la estructura?)"
    assert linea_verify < min(cargas), "la verificacion no precede a la carga"


def test_loaded_se_marca_solo_al_final_de_load():
    """`_loaded` se marca después de construir el PredictorV4 (carga completa)."""
    load_fn = _fn(API_DIR / "traffic.py", "_load", "TwoLevelPredictor")
    asignaciones = [
        n.lineno for n in ast.walk(load_fn)
        if isinstance(n, ast.Assign) for t in n.targets
        if isinstance(t, ast.Attribute) and t.attr == "_loaded"
    ]
    construccion = [
        n.lineno for n in ast.walk(load_fn)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "PredictorV4"
    ]
    assert asignaciones and construccion
    assert min(asignaciones) > max(construccion), "_loaded se marca antes de terminar la carga"


# ───────────── frontend · estructural, NO verificacion de navegador ─────────────

FRONT_EDITADOS = [
    "config.js", "traffic.js", "vulnerabilities.js",
    "alerts.js", "devices.js", "recommendations.js",
]


def test_frontend_no_interpola_message_en_innerhtml():
    """Ningun `message`/`errorMessage` variable se inserta ya via innerHTML."""
    patron = re.compile(r"innerHTML\s*\+?=\s*`[^`]*\$\{\s*(message|errorMessage)\s*\}", re.S)
    ofensores = [
        n for n in FRONT_EDITADOS
        if patron.search((FRONTEND / "js" / n).read_text(encoding="utf-8"))
    ]
    assert not ofensores, f"mensaje variable via innerHTML en: {ofensores}"


def test_vulnerabilities_no_interpola_cve_id_en_onclick():
    src = (FRONTEND / "js" / "vulnerabilities.js").read_text(encoding="utf-8")
    assert "onclick=\"showVulnerabilityDetail(" not in src
    assert "showVulnerabilityDetail('${" not in src
    # 8B.2R: el identificador ya no viaja como atributo en la plantilla, sino
    # asignado por DOM con `dataset`; ver test_D_dataset_asignado_por_dom_*.
    assert ".dataset.cve" in src, "falta el traspaso por dataset"
    assert "addEventListener" in src, "falta la delegacion de eventos"


def test_traffic_no_interpola_datos_de_api_en_innerhtml():
    src = (FRONTEND / "js" / "traffic.js").read_text(encoding="utf-8")
    for expr in ("${l1.description}", "${l2.description}", "${predLabel}", "<td>${model}</td>"):
        assert expr not in src, f"{expr} sigue interpolandose en HTML"


def test_sanitize_sigue_disponible_para_contexto_de_elemento():
    src = (FRONTEND / "js" / "config.js").read_text(encoding="utf-8")
    assert "function sanitize(" in src, "no debe eliminarse: otros modulos la usan"


# ═══════════════════ Fase 8B.2R · correcciones bloqueantes ═══════════════════

from app.ml.artifact_integrity import REQUIRED_COUNT, REQUIRED_RELATIVE_PATHS


def _man(**cambios):
    """Copia del manifiesto real con las mutaciones indicadas."""
    m = load_manifest()
    m.update(cambios)
    return m


def _escribir(tmp_path, m):
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m), encoding="utf-8")
    return p


# ── A · contrato exacto del manifiesto ──

def test_A_regresion_manifiesto_incompleto_con_count_completo(tmp_path):
    """Defecto de 8B.2: un `artifact_count` completo con UNA entrada era aceptado."""
    m = load_manifest()
    m["artifacts"] = m["artifacts"][:1]          # artifact_count sigue siendo 10
    with pytest.raises(ArtifactIntegrityError, match="no coincide con el numero de entradas"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_esquema_incorrecto_aborta(tmp_path):
    with pytest.raises(ArtifactIntegrityError, match="Esquema de manifiesto inesperado"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, _man(manifest_schema="otro/v9")))


def test_A_count_distinto_de_diez_aborta(tmp_path):
    m = load_manifest()
    m["artifacts"] = m["artifacts"][:9]
    m["artifact_count"] = 9
    with pytest.raises(ArtifactIntegrityError, match="se exigen exactamente 10"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_artefacto_obligatorio_omitido_aborta(tmp_path):
    m = load_manifest()
    m["artifacts"] = m["artifacts"][:9] + [dict(m["artifacts"][0])]   # 10 entradas, uno falta
    m["artifacts"][-1]["relative_path"] = m["artifacts"][0]["relative_path"]
    with pytest.raises(ArtifactIntegrityError, match="duplicad|ausentes"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_ruta_duplicada_aborta(tmp_path):
    m = load_manifest()
    m["artifacts"][1] = dict(m["artifacts"][0])
    with pytest.raises(ArtifactIntegrityError, match="Rutas duplicadas"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_artefacto_adicional_no_previsto_aborta(tmp_path):
    m = load_manifest()
    extra = dict(m["artifacts"][0])
    extra["relative_path"] = "models/extra.joblib"
    extra["name"] = "extra"
    m["artifacts"] = m["artifacts"][:9] + [extra]
    with pytest.raises(ArtifactIntegrityError, match="no previstos|ausentes"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_sha_malformado_aborta(tmp_path):
    m = load_manifest()
    m["artifacts"][0]["sha256"] = "XYZ"
    with pytest.raises(ArtifactIntegrityError, match="malformado"):
        verify_artifacts(MODELS_ROOT, manifest_path=_escribir(tmp_path, m))


def test_A_conjunto_verificado_es_exactamente_el_obligatorio():
    assert len(REQUIRED_RELATIVE_PATHS) == REQUIRED_COUNT == 10
    assert set(verify_artifacts(MODELS_ROOT)) == set(REQUIRED_RELATIVE_PATHS)


# ── B · carga atomica ──

@pytest.mark.skipif(not MODELS_ROOT.is_dir(), reason="modelos no disponibles")
def test_B_fallo_en_el_segundo_joblib_deja_el_predictor_vacio(monkeypatch):
    """Conductual: el 1.er joblib carga, el 2.º falla -> el predictor sigue vacío."""
    import types
    import joblib
    from app.api import traffic as T

    llamadas = {"n": 0}

    def falso_load(path, *a, **k):
        llamadas["n"] += 1
        if llamadas["n"] == 1:
            return types.SimpleNamespace()
        raise RuntimeError("fallo simulado en el segundo artefacto")

    monkeypatch.setattr(joblib, "load", falso_load)
    monkeypatch.setattr(T.settings, "ml_models_base_path", str(MODELS_ROOT))
    pred = T.TwoLevelPredictor()
    with pytest.raises(RuntimeError, match="fallo simulado"):
        pred._load()
    assert pred._loaded is False, "_loaded no debe quedar en True"
    assert pred.engine is None, "sobrevivio estado parcial"
    assert llamadas["n"] == 2, "deberia haberse detenido en el segundo"


def test_B_load_usa_las_rutas_verificadas():
    """`PredictorV4.__init__` carga desde `verified[...]`, no rearma rutas desde la raíz."""
    init = _fn(ML_DIR / "predictor_v4.py", "__init__", "PredictorV4")
    cuerpo = ast.dump(init)
    assert "verified" in cuerpo, "no usa el resultado de verify_artifacts"
    src = ast.get_source_segment((ML_DIR / "predictor_v4.py").read_text(encoding="utf-8"), init)
    assert "self.root /" not in src and "root /" not in src, "rearma rutas propias"


# ── C · error de integridad en la dependencia FastAPI ──

def test_C_get_predictor_devuelve_contrato_uniforme(monkeypatch):
    from app.api import traffic as T

    secreto = "/ruta/local/modelo.joblib esperado abc123 obtenido def456"

    def boom():
        raise T.ArtifactIntegrityError(secreto)

    monkeypatch.setattr(T.TwoLevelPredictor, "get_instance", staticmethod(boom))

    with pytest.raises(HTTPException) as exc:
        T.get_predictor()

    assert exc.value.status_code == 500
    detalle = str(exc.value.detail)
    for fragmento in ("/ruta/local", "abc123", "def456", ".joblib", "Traceback"):
        assert fragmento not in detalle, f"la respuesta filtra {fragmento!r}"
    assert re.search(r"Referencia: [0-9a-f-]{36}", detalle)


def test_C_get_predictor_registra_el_detalle(monkeypatch, caplog):
    from app.api import traffic as T

    monkeypatch.setattr(
        T.TwoLevelPredictor, "get_instance",
        staticmethod(lambda: (_ for _ in ()).throw(T.ArtifactIntegrityError("HASH_XYZ_123"))),
    )
    with caplog.at_level(logging.ERROR, logger="app.utils.error_handling"):
        with pytest.raises(HTTPException):
            T.get_predictor()
    assert "HASH_XYZ_123" in caplog.text


# ── D · atributo data-cve ──

def test_D_ningun_cve_interpolado_en_atributo_html():
    """Detecta específicamente la interpolación en atributo, no solo `onclick`."""
    src = (FRONTEND / "js" / "vulnerabilities.js").read_text(encoding="utf-8")
    # data-arg solo lleva números de página calculados por el propio panel
    src = re.sub(r'data-arg="\$\{(i|totalPages|currentPage [+-] 1)\}"', "", src)
    patron = re.compile(r'data-[a-z-]+\s*=\s*"\$\{')
    assert not patron.search(src), "identificador interpolado dentro de un atributo HTML"
    assert 'data-cve="${sanitize(' not in src
    assert "sanitize(vuln.cve_id)}\"" not in src


def test_D_dataset_asignado_por_dom_y_delegacion_intacta():
    src = (FRONTEND / "js" / "vulnerabilities.js").read_text(encoding="utf-8")
    assert ".dataset.cve" in src, "falta la asignacion por dataset"
    assert "addEventListener" in src, "se perdio la delegacion"
    assert "vuln-detail-btn" in src and "vuln-row" in src


def test_D_sanitize_escapa_comillas():
    """`sanitize()` cubre tambien los atributos (conducta: frontend/tests/)."""
    src = (FRONTEND / "js" / "config.js").read_text(encoding="utf-8")
    assert "&quot;" in src and "&#39;" in src


# ── E · trazabilidad ──

def test_E_un_solo_identificador_por_excepcion_en_vulnerabilities():
    src = (API_DIR / "vulnerabilities.py").read_text(encoding="utf-8")
    assert '"description": _err_txt' in src and '"error": _err_txt' in src


def test_E_el_400_no_genera_identificador_descartado():
    src = (API_DIR / "notifications.py").read_text(encoding="utf-8")
    assert "log_internal_error(\"validando tipo o prioridad" not in src
    assert "logger.warning" in src
    assert "status_code=400" in src


# ── F · cache-busting ──

def test_F_versiones_de_script_incrementadas():
    esperado = {
        "config.js": 5, "alerts.js": 10, "devices.js": 6,
        "recommendations.js": 7, "notifications.js": 5,
        "vulnerabilities.js": 12, "traffic.js": 1,
    }
    encontrado: dict[str, set[int]] = {}
    for html in sorted(FRONTEND.glob("*.html")):
        for f, v in re.findall(r"js/([a-z-]+\.js)\?v=(\d+)", html.read_text(encoding="utf-8")):
            encontrado.setdefault(f, set()).add(int(v))
    for f, v in esperado.items():
        assert f in encontrado, f"{f} sin version en ningun HTML"
        # Una sola versión por script en todos los HTML, y al menos la de la Fase 8B.2
        # (cada cambio posterior del JS la vuelve a subir; 2026-12-11: fechas en UTC).
        assert len(encontrado[f]) == 1, f"{f}: versiones inconsistentes {encontrado[f]}"
        assert min(encontrado[f]) >= v, f"{f}: versión {encontrado[f]} menor que la de 8B.2 ({v})"

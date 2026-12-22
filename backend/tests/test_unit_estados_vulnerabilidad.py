"""Pruebas de compatibilidad con estados historicos de DeviceVulnerability (Fase 9B.5S).

La columna `device_vulnerabilities.status` es VARCHAR sin restriccion y contiene
tanto los valores en minuscula que escribe el enum vigente como valores en
MAYUSCULAS escritos antes. Las lecturas deben tolerar ambas variantes; las
escrituras nuevas siguen en minuscula.

Autocontenidas: usan el SQLite en memoria de `conftest.py` y **no dependen de los
nueve registros de la base PostgreSQL real**. Cada prueba crea sus propias filas.
"""

import pytest

from app.models.device_vulnerability import DeviceVulnerability, VulnerabilityStatus
from app.services.correlation_service import (
    CorrelationService,
    normalize_status,
    status_variants,
)
from app.services.alert_service import AlertService
from app.api.vulnerabilities import _overall_status


# ── Ayudantes ────────────────────────────────────────────────────────────────

def _vinculo(db, device, vuln, status):
    """Crea un vinculo con el estado EXACTO indicado, sin normalizarlo."""
    dv = DeviceVulnerability(
        device_id=device.id,
        vulnerability_id=vuln.id,
        status=status,
    )
    db.add(dv)
    db.flush()
    return dv


class _DV:
    """Doble minimo con solo el atributo que `_overall_status` consulta."""

    def __init__(self, status):
        self.status = status


# ── Normalizacion ────────────────────────────────────────────────────────────

class TestNormalizacion:
    @pytest.mark.parametrize("entrada,esperado", [
        ("open", "open"),
        ("OPEN", "open"),
        ("  OPEN  ", "open"),
        ("Resolved", "resolved"),
        ("IN_PROGRESS", "in_progress"),
        (VulnerabilityStatus.OPEN, "open"),
        (VulnerabilityStatus.RESOLVED, "resolved"),
        (None, ""),
        ("", ""),
    ])
    def test_normalize_status(self, entrada, esperado):
        assert normalize_status(entrada) == esperado

    @pytest.mark.parametrize("entrada", ["open", "OPEN", VulnerabilityStatus.OPEN])
    def test_status_variants_cubre_ambas_grafias(self, entrada):
        assert set(status_variants(entrada)) == {"open", "OPEN"}

    def test_status_variants_vacio_no_genera_filtro_absurdo(self):
        assert status_variants(None) == []
        assert status_variants("") == []


# ── Estadisticas de correlacion ──────────────────────────────────────────────

class TestEstadisticasDeCorrelacion:
    def test_cuenta_open_y_OPEN_como_abiertos(self, db, make_device, make_vulnerability):
        d1, d2, d3 = make_device(), make_device(), make_device()
        v = make_vulnerability()
        _vinculo(db, d1, v, "open")
        _vinculo(db, d2, v, "OPEN")
        _vinculo(db, d3, v, "OPEN")

        stats = CorrelationService(db).get_correlation_statistics()

        assert stats["total_correlations"] == 3
        assert stats["open_vulnerabilities"] == 3, "los estados en mayusculas deben contarse"

    def test_cuenta_resolved_y_RESOLVED_como_resueltos(
        self, db, make_device, make_vulnerability
    ):
        d1, d2 = make_device(), make_device()
        v = make_vulnerability()
        _vinculo(db, d1, v, "resolved")
        _vinculo(db, d2, v, "RESOLVED")

        stats = CorrelationService(db).get_correlation_statistics()

        assert stats["resolved_vulnerabilities"] == 2
        assert stats["open_vulnerabilities"] == 0

    def test_top_vulnerabilities_incluye_ambas_grafias(
        self, db, make_device, make_vulnerability
    ):
        d1, d2 = make_device(), make_device()
        v = make_vulnerability()
        _vinculo(db, d1, v, "open")
        _vinculo(db, d2, v, "OPEN")

        stats = CorrelationService(db).get_correlation_statistics()

        top = [t for t in stats["top_vulnerabilities"] if t["cve_id"] == v.cve_id]
        assert len(top) == 1
        assert top[0]["affected_devices"] == 2

    def test_get_device_vulnerabilities_filtra_ambas_grafias(
        self, db, make_device, make_vulnerability
    ):
        d = make_device()
        va, vb = make_vulnerability(), make_vulnerability()
        _vinculo(db, d, va, "OPEN")
        _vinculo(db, d, vb, "resolved")
        svc = CorrelationService(db)

        # El contrato publico del parametro no cambia: se sigue pasando "open".
        assert len(svc.get_device_vulnerabilities(d.id, status="open")) == 1
        assert len(svc.get_device_vulnerabilities(d.id, status="OPEN")) == 1
        assert len(svc.get_device_vulnerabilities(d.id, status="resolved")) == 1
        assert len(svc.get_device_vulnerabilities(d.id)) == 2


# ── Prioridad de alertas ─────────────────────────────────────────────────────

class TestPrioridadDeAlertas:
    """`_calculate_priority` suma +10 con mas de 5 vulnerabilidades abiertas y +5
    con mas de 2. Las dos grafias deben contar por igual."""

    def _prioridad(self, db, device):
        return AlertService(db)._calculate_priority(
            severity="low", device_id=device.id, alert_type="other"
        )

    def test_seis_abiertos_en_mayusculas_suman_igual_que_en_minusculas(
        self, db, make_device, make_vulnerability
    ):
        d_min, d_may = make_device(), make_device()
        for _ in range(6):
            _vinculo(db, d_min, make_vulnerability(), "open")
            _vinculo(db, d_may, make_vulnerability(), "OPEN")

        assert self._prioridad(db, d_min) == self._prioridad(db, d_may)

    def test_los_estados_historicos_alcanzan_el_tramo_superior(
        self, db, make_device, make_vulnerability
    ):
        """Seis vinculos en MAYUSCULAS deben valer +10, no 0."""
        d_sin, d_may = make_device(), make_device()
        for _ in range(6):
            _vinculo(db, d_may, make_vulnerability(), "OPEN")

        base = self._prioridad(db, d_sin)
        con_historicos = self._prioridad(db, d_may)

        assert con_historicos == base + 10

    def test_los_resueltos_no_suman(self, db, make_device, make_vulnerability):
        d_sin, d_res = make_device(), make_device()
        for _ in range(6):
            _vinculo(db, d_res, make_vulnerability(), "RESOLVED")

        assert self._prioridad(db, d_res) == self._prioridad(db, d_sin)


# ── Estado agregado por CVE ──────────────────────────────────────────────────

class TestOverallStatus:
    @pytest.mark.parametrize("estados,esperado", [
        (["resolved", "resolved"], "PATCHED"),
        (["RESOLVED", "RESOLVED"], "PATCHED"),
        (["resolved", "RESOLVED"], "PATCHED"),
        (["in_progress", "resolved"], "MITIGATED"),
        (["IN_PROGRESS", "RESOLVED"], "MITIGATED"),
        (["in_progress", "IN_PROGRESS"], "MITIGATED"),
        (["open", "resolved"], "OPEN"),
        (["OPEN", "RESOLVED"], "OPEN"),
        (["open"], "OPEN"),
        (["OPEN"], "OPEN"),
        ([], "OPEN"),
    ])
    def test_matriz_de_grafias(self, estados, esperado):
        assert _overall_status([_DV(e) for e in estados]) == esperado

    def test_mayusculas_solas_ya_no_son_inalcanzables(self):
        """Antes de 9B.5S se comparaba contra 'RESOLVED' literal, de modo que los
        estados en minuscula del enum vigente nunca producian PATCHED."""
        assert _overall_status([_DV("resolved")]) == "PATCHED"
        assert _overall_status([_DV("in_progress")]) == "MITIGATED"

    def test_contrato_publico_sigue_en_mayusculas(self):
        for estados in (["resolved"], ["in_progress"], ["open"]):
            assert _overall_status([_DV(e) for e in estados]).isupper()


# ── Escrituras ───────────────────────────────────────────────────────────────

class TestEscrituras:
    def test_los_vinculos_nuevos_se_escriben_en_minuscula(
        self, db, make_device, make_vulnerability
    ):
        d, v = make_device(), make_vulnerability()
        svc = CorrelationService(db)

        dv = svc.link_device_to_vulnerability(device_id=d.id, vulnerability_id=v.id)

        assert dv.status == "open"
        assert dv.status == VulnerabilityStatus.OPEN.value

    def test_la_resolucion_se_escribe_en_minuscula(
        self, db, make_device, make_vulnerability
    ):
        d, v = make_device(), make_vulnerability()
        _vinculo(db, d, v, "OPEN")
        svc = CorrelationService(db)

        assert svc.resolve_device_vulnerability(d.id, v.id) is True

        dv = db.query(DeviceVulnerability).filter_by(
            device_id=d.id, vulnerability_id=v.id
        ).one()
        assert dv.status == "resolved"
        assert dv.status == VulnerabilityStatus.RESOLVED.value


# ── No regresion de los consumidores que ya toleraban ambas ──────────────────

class TestConsumidoresYaTolerantes:
    def test_risk_score_sigue_contando_ambas_grafias(
        self, db, make_device, make_vulnerability
    ):
        """`device_service` ya usaba `.in_(["open","OPEN"])`; 9B.5S no lo tocó."""
        from app.services.device_service import DeviceService

        d = make_device()
        _vinculo(db, d, make_vulnerability(cvss_score=9.8, severity="critical"), "open")
        _vinculo(db, d, make_vulnerability(cvss_score=9.8, severity="critical"), "OPEN")

        svc = DeviceService(db)
        svc.update_device_risk_score(d.id)
        db.flush()

        assert d.risk_score > 0, "ambos vinculos deben influir en el risk_score"

    def test_get_devices_with_vulnerabilities_tolera_ambas(
        self, db, make_device, make_vulnerability
    ):
        from app.services.device_service import DeviceService

        d_min, d_may = make_device(), make_device()
        _vinculo(db, d_min, make_vulnerability(), "open")
        _vinculo(db, d_may, make_vulnerability(), "OPEN")

        ids = {d.id for d in DeviceService(db).get_devices_with_vulnerabilities()}

        assert d_min.id in ids
        assert d_may.id in ids, "el dispositivo con estado historico no debe perderse"

"""
Pytest fixtures for IoT Security Platform unit tests.
Uses SQLite in-memory database with nested transaction isolation.
"""
import sys
import os
import uuid
import pytest
from datetime import datetime, timedelta
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session

# ── Aislamiento de logs (Fase 3C) ────────────────────────────────────────────
# Debe ejecutarse ANTES de importar cualquier modulo `app.*`: varios modulos
# llaman a setup_logger() al importarse y crearian un handler de archivo
# apuntando a backend/logs/. Las variables de entorno tienen prioridad sobre
# el .env en pydantic-settings, asi que esto gana.
#
# Solo se desactiva el handler de ARCHIVO. El logging de consola sigue activo,
# de modo que pytest puede capturarlo y `caplog` funciona con normalidad.
# No se usa logging.disable(): silenciaria todo y ocultaria errores reales.
#
# Las pruebas de tests/test_unit_logger.py habilitan el archivo de forma
# explicita y escriben unicamente dentro de tmp_path.
os.environ["LOG_FILE_ENABLED"] = "false"
# Nunca la base del .env: una prueba que olvide sustituirla no toca datos reales.
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["SECRET_KEY"] = "clave-solo-para-las-pruebas-" + "x" * 32
os.environ["RATE_LIMIT_PER_MINUTE"] = "0"   # las pruebas del límite crean el suyo
os.environ["ALLOWED_HOSTS"] = "localhost,127.0.0.1,testserver"

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.database import Base


@pytest.fixture(scope="session")
def engine():
    """Create a SQLite in-memory engine shared across the session."""
    _engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    # Import all models so their tables are registered on Base.metadata
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=_engine)
    yield _engine
    Base.metadata.drop_all(bind=_engine)
    _engine.dispose()


@pytest.fixture
def db(engine):
    """
    Provide a database session that rolls back all changes after each test.
    Uses a connection-level transaction with SAVEPOINT so that service-level
    commits are intercepted and converted to savepoints.
    """
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection)

    # Intercept session.commit() so service code that commits
    # doesn't actually commit to the real connection transaction
    nested = connection.begin_nested()

    @event.listens_for(session, "after_transaction_end")
    def restart_savepoint(session, trans):
        nonlocal nested
        if trans.nested and not trans._parent.nested:
            nested = connection.begin_nested()

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture(autouse=True)
def acceso_concedido(request, monkeypatch):
    """Las pruebas de la API entran como la cuenta del hogar.

    Las de acceso (test_unit_acceso.py) llevan la marca `acceso_real` y pasan por
    la comprobación de verdad.
    """
    if request.node.get_closest_marker("acceso_real"):
        yield
        return
    from app.api import auth as api_auth
    from app.main import app
    exigir_acceso = api_auth.exigir_acceso
    monkeypatch.setattr(api_auth, "exigir_acceso", lambda *a: None)   # peticiones grandes
    app.dependency_overrides[exigir_acceso] = lambda: None
    yield
    app.dependency_overrides.pop(exigir_acceso, None)


def pytest_configure(config):
    config.addinivalue_line("markers", "acceso_real: no salta la comprobación de acceso")


# ── Helper factory fixtures ─────────────────────────────────────

def _short_uid():
    """Generate a short unique suffix for test data."""
    return uuid.uuid4().hex[:8]


@pytest.fixture
def make_device(db):
    """Factory fixture to create a Device with unique MAC addresses."""
    from app.models.device import Device, DeviceStatus

    def _make(
        mac_address=None,
        ip_address=None,
        hostname=None,
        device_type="camera",
        manufacturer="TestMfg",
        model="TestModel",
        status=DeviceStatus.ACTIVE,
    ):
        uid = _short_uid()
        device = Device(
            mac_address=mac_address or f"TE:ST:{uid[:2]}:{uid[2:4]}:{uid[4:6]}:{uid[6:8]}",
            ip_address=ip_address or f"10.{hash(uid) % 256}.{hash(uid+'a') % 256}.{hash(uid+'b') % 256}",
            hostname=hostname or f"test-device-{uid}",
            device_type=device_type,
            manufacturer=manufacturer,
            model=model,
            status=status,
        )
        db.add(device)
        db.flush()
        return device

    return _make


@pytest.fixture
def make_alert(db, make_device):
    """Factory fixture to create an Alert."""
    from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus

    def _make(
        device=None,
        alert_type=AlertType.MALICIOUS_TRAFFIC,
        severity=AlertSeverity.HIGH,
        title=None,
        status=AlertStatus.ACTIVE,
    ):
        uid = _short_uid()
        if device is None:
            device = make_device()
        alert = Alert(
            device_id=device.id,
            alert_type=alert_type,
            severity=severity,
            title=title or f"Test Alert {uid}",
            description=f"Test description {uid}",
            status=status,
            priority=50,
        )
        db.add(alert)
        db.flush()
        return alert

    return _make


@pytest.fixture
def make_vulnerability(db):
    """Factory fixture to create a Vulnerability."""
    from app.models.vulnerability import Vulnerability

    def _make(
        cve_id=None,
        severity="high",
        cvss_score=7.5,
        description="Test vulnerability",
    ):
        uid = _short_uid()
        vuln = Vulnerability(
            cve_id=cve_id or f"CVE-2024-{uid}",
            severity=severity,
            cvss_score=cvss_score,
            description=description,
            published_date=datetime.utcnow() - timedelta(days=1),
            last_modified_date=datetime.utcnow(),
            affected_products=[],
            references=[],
            cwe_ids=[],
        )
        db.add(vuln)
        db.flush()
        return vuln

    return _make

"""
Configuración de base de datos PostgreSQL con SQLAlchemy
"""
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.pool import QueuePool
from typing import Generator
import logging

from app.config import settings

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════
# Engine Configuration
# ═══════════════════════════════════════════════════════════════

engine = create_engine(
    settings.database_url,
    poolclass=QueuePool,
    pool_size=settings.database_pool_size,
    max_overflow=settings.database_max_overflow,
    pool_pre_ping=True,  # Verificar conexiones antes de usarlas
    echo=settings.debug,  # Log SQL queries en modo debug
)

# ═══════════════════════════════════════════════════════════════
# Session Configuration
# ═══════════════════════════════════════════════════════════════

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# ═══════════════════════════════════════════════════════════════
# Base Class for Models
# ═══════════════════════════════════════════════════════════════

Base = declarative_base()

# ═══════════════════════════════════════════════════════════════
# Database Events
# ═══════════════════════════════════════════════════════════════

@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_conn, connection_record):
    """Configurar pragmas para SQLite (si se usa)"""
    if "sqlite" in settings.database_url:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


@event.listens_for(engine, "connect")
def receive_connect(dbapi_conn, connection_record):
    """Log cuando se establece una conexión"""
    logger.debug("Database connection established")


@event.listens_for(engine, "close")
def receive_close(dbapi_conn, connection_record):
    """Log cuando se cierra una conexión"""
    logger.debug("Database connection closed")


# ═══════════════════════════════════════════════════════════════
# Dependency Injection
# ═══════════════════════════════════════════════════════════════

def get_db() -> Generator[Session, None, None]:
    """
    Dependency para obtener sesión de base de datos.
    Uso en FastAPI:
        @app.get("/items")
        def read_items(db: Session = Depends(get_db)):
            ...
    """
    db = SessionLocal()
    try:
        yield db
        # El request es dueño de la transacción: si el endpoint terminó sin
        # excepción, se persiste todo lo que los servicios dejaron en flush().
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


# ═══════════════════════════════════════════════════════════════
# Database Utilities
# ═══════════════════════════════════════════════════════════════

def init_db() -> None:
    """
    Inicializar base de datos creando todas las tablas.
    NOTA: En producción, usar Alembic para migraciones.
    """
    try:
        Base.metadata.create_all(bind=engine)
        ensure_enum_values()
        logger.info("✓ Database tables created successfully")
    except Exception as e:
        logger.error(f"✗ Error creating database tables: {e}")
        raise


def ensure_enum_values() -> None:
    """Añade a los tipos ENUM de PostgreSQL los valores nuevos de los modelos.

    create_all() crea los tipos solo cuando la tabla no existe; en una base ya
    creada, un valor nuevo del enum (p. ej. NotificationStatus.NOT_SENT) no
    llega. Alembic no está configurado, así que se añade aquí, de forma
    idempotente. En SQLite no hace falta (los enum son texto).
    """
    if engine.dialect.name != "postgresql":
        return
    from app.models.notification import NotificationStatus
    nuevos = {"notificationstatus": [NotificationStatus.NOT_SENT.name]}
    try:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            for tipo, valores in nuevos.items():
                for v in valores:
                    conn.execute(text(f"ALTER TYPE {tipo} ADD VALUE IF NOT EXISTS '{v}'"))
    except Exception as e:  # no impide arrancar: se informa
        logger.warning(f"No se pudieron añadir valores ENUM nuevos: {e}")


def drop_db() -> None:
    """
    Eliminar todas las tablas de la base de datos.
    ⚠️ USAR CON PRECAUCIÓN - Solo para desarrollo/testing
    """
    try:
        Base.metadata.drop_all(bind=engine)
        logger.warning("⚠️  All database tables dropped")
    except Exception as e:
        logger.error(f"✗ Error dropping database tables: {e}")
        raise


def check_db_connection() -> bool:
    """
    Verificar que la conexión a la base de datos funciona.
    Returns:
        bool: True si la conexión es exitosa
    """
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        logger.info("✓ Database connection successful")
        return True
    except Exception as e:
        logger.error(f"✗ Database connection failed: {e}")
        return False


def get_db_info() -> dict:
    """
    Obtener información sobre la base de datos.
    Returns:
        dict: Información de la base de datos
    """
    try:
        with engine.connect() as conn:
            # Obtener versión de PostgreSQL
            result = conn.execute(text("SELECT version()"))
            version = result.fetchone()[0]
            
            # Obtener tamaño de la base de datos usando parámetro bind
            db_name = settings.database_url.split("/")[-1].split("?")[0]
            result = conn.execute(
                text("SELECT pg_size_pretty(pg_database_size(:db_name))"),
                {"db_name": db_name}
            )
            size = result.fetchone()[0]
            
            return {
                "version": version,
                "size": size,
                "url": settings.database_url.split("@")[1] if "@" in settings.database_url else "N/A",
                "pool_size": settings.database_pool_size,
                "max_overflow": settings.database_max_overflow
            }
    except Exception as e:
        logger.error(f"Error getting database info: {e}")
        return {
            "error": str(e)
        }


# ═══════════════════════════════════════════════════════════════
# Context Manager for Transactions
# ═══════════════════════════════════════════════════════════════

class DatabaseSession:
    """
    Context manager para manejar sesiones de base de datos.
    
    Uso:
        with DatabaseSession() as db:
            device = db.query(Device).first()
            ...
    """
    
    def __enter__(self) -> Session:
        self.db = SessionLocal()
        return self.db
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self.db.rollback()
            logger.error(f"Transaction rolled back due to: {exc_val}")
        else:
            self.db.commit()
        self.db.close()


# ═══════════════════════════════════════════════════════════════
# Testing Utilities
# ═══════════════════════════════════════════════════════════════

def create_test_db():
    """Crear base de datos de prueba"""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    
    # Usar SQLite en memoria para tests
    test_engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False}
    )
    
    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine
    )
    
    Base.metadata.create_all(bind=test_engine)
    
    return test_engine, TestSessionLocal


if __name__ == "__main__":
    # Test de conexión
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 70)
    print("  Database Connection Test")
    print("=" * 70)
    
    if check_db_connection():
        info = get_db_info()
        print("\n  Database Information:")
        for key, value in info.items():
            print(f"    {key}: {value}")
    
    print("=" * 70)
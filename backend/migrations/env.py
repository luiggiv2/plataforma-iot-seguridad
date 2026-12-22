"""Entorno de Alembic: usa la base y los modelos de la aplicación."""
from alembic import context
from sqlalchemy import text

import app.models  # noqa: F401  (registra las tablas)
from app.database import Base, engine

with engine.connect() as conexion:
    context.configure(connection=conexion, target_metadata=Base.metadata,
                      render_as_batch=conexion.dialect.name == "sqlite")
    with context.begin_transaction():
        if conexion.dialect.name == "postgresql":
            # Si arrancan varios procesos a la vez, migra uno y los demás esperan.
            conexion.execute(text("SELECT pg_advisory_xact_lock(20261222)"))
        context.run_migrations()

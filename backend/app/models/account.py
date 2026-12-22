"""Cuentas de acceso al panel."""
from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String

from app.database import Base

HOGAR = "hogar"
SOLO_VER = "solo_ver"


class Account(Base):
    """Acceso al panel. Hay una cuenta del hogar y, si se quiere, un acceso
    «solo ver»; por eso `kind` es único y no hay nombres de usuario.
    """

    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True)
    kind = Column(String(20), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    # Va dentro de cada sesión: al aumentarlo dejan de valer todas las anteriores.
    session_version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_login_at = Column(DateTime, nullable=True)

"""Historial: qué se cambió, cuándo y desde dónde."""
from typing import Any

from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent


def anotar(db: Session, tipo: str, texto: str, **datos: Any) -> None:
    """Añade una línea al historial, dentro de la misma transacción que el cambio.

    No se enlaza con el dispositivo ni con la alerta (claves foráneas): al
    borrarlos se perdería también la anotación. Sus números van en los datos.
    """
    quien = db.info.get("quien", {"cuenta": "consola", "origen": "este equipo"})
    db.add(SecurityEvent(event_type=tipo, severity="info", description=texto[:1000],
                         event_metadata={**quien, **datos}))


def quien_es(db: Session, cuenta: str, origen: str) -> None:
    """Lo fija la comprobación de acceso; la sesión de base dura una petición."""
    db.info["quien"] = {"cuenta": cuenta, "origen": origen}

"""Historial de cambios (solo para la cuenta del hogar)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.auth import exigir_hogar
from app.config import settings
from app.database import get_db
from app.models.security_event import SecurityEvent

router = APIRouter(prefix="/api/history", tags=["history"], dependencies=[Depends(exigir_hogar)])


@router.get("/")
def listar(db: Session = Depends(get_db), limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)) -> dict:
    q = db.query(SecurityEvent)
    filas = q.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": q.count(),
        "events": [{
            "id": e.id,
            "type": e.event_type,
            "description": e.description,
            "account": (e.event_metadata or {}).get("cuenta"),
            "origin": (e.event_metadata or {}).get("origen"),
            "timestamp": e.timestamp.isoformat(),
        } for e in filas],
    }


@router.get("/retention")
def plazos() -> dict:
    """Días que se guardan los datos. 0 = no se borran."""
    return {"traffic_days": settings.retention_traffic_days, "history_days": settings.retention_history_days,
            "active": settings.scheduler_enabled}

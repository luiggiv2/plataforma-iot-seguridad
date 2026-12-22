"""Incidentes: una sola alerta por ataque, aunque se repita, y la respuesta de la casa.

Si un aparato vuelve a dar el mismo tipo de ataque y la alerta anterior sigue abierta,
no se crea otra: se suma a la que hay. Tras VENTANA sin repetirse, el siguiente cuenta
como un incidente nuevo.

Una «falsa alarma» se cierra y deja de contar en el riesgo. Durante
`false_alarm_quiet_hours`, el mismo aviso (mismo aparato y mismo tipo de ataque) se
anota en ella sin volver a molestar. Cualquier otro tipo de ataque avisa como siempre.
"""
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import func

from app.config import settings
from app.ml.recomendador import ACTION_IDS
from app.models.alert import Alert, AlertSeverity, AlertStatus, AlertType
from app.models.device import Device

VENTANA = timedelta(hours=24)
ACTIVO = timedelta(hours=1)      # «sigue pasando» si se repitió hace menos
REPETIDO = 5                     # a partir de aquí es crítico

ATAQUE, FALSA_ALARMA, NO_SE = "attack", "false_alarm", "unsure"
ABIERTAS = (AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED)


def ultima_vez(alerta) -> Optional[datetime]:
    return alerta.last_seen or alerta.created_at


def ultima_vez_sql():
    return func.coalesce(Alert.last_seen, Alert.created_at)


def se_puede_juzgar(alerta) -> bool:
    """Solo lo que dijo el detector. Las fallas y los aparatos nuevos se responden en su página."""
    return (alerta.alert_type != AlertType.VULNERABILITY_FOUND
            and (alerta.alert_metadata or {}).get("origen") != "reconocimiento")


def _tipo(meta: Optional[Dict[str, Any]]) -> Optional[str]:
    meta = meta or {}
    return meta.get("primary_attack") or meta.get("attack_type")


def titulo(meta: Dict[str, Any]) -> str:
    n = meta["total_flows"]
    return f"Actividad sospechosa: {meta['malicious_count']} de {n} {'conexión' if n == 1 else 'conexiones'}"


def descripcion(meta: Dict[str, Any]) -> str:
    rec = meta.get("recommendation") or {}
    return (f"Conexiones analizadas: {meta['total_flows']}\n"
            f"Maliciosas: {meta['malicious_count']}\n"
            f"Anomalías: {meta.get('anomaly_count', 0)}\n"
            f"Tipos de ataque: {meta['attack_types']}\n"
            f"Acción sugerida (requiere aprobación humana): {rec.get('action', 'N/A')}\n"
            f"Razón: {rec.get('reasoning', '')}")


def _cuentas(meta: Dict[str, Any]) -> Tuple[int, int, int, Dict[str, int]]:
    """Una detección suelta equivale a un lote de una conexión."""
    return (meta.get("total_flows", 1), meta.get("malicious_count", 1),
            meta.get("anomaly_count", int(bool(meta.get("is_anomaly")))),
            meta.get("attack_types") or {_tipo(meta) or "?": 1})


def _sumar(antes: Dict[str, Any], ahora: Dict[str, Any]) -> Dict[str, Any]:
    a, b = _cuentas(antes), _cuentas(ahora)
    recs = [r for r in (antes.get("recommendation"), ahora.get("recommendation")) if r]
    return {**antes, "primary_attack": _tipo(antes),
            "total_flows": a[0] + b[0], "malicious_count": a[1] + b[1], "anomaly_count": a[2] + b[2],
            "attack_types": {k: a[3].get(k, 0) + b[3].get(k, 0) for k in {**a[3], **b[3]}},
            # la más prudente de las dos: que se calme no borra lo anterior
            "recommendation": max(recs, key=lambda r: ACTION_IDS.get(r.get("action"), 0), default=None)}


def registrar(servicio, device_id: int, title: str, description: str,
              metadata: Dict[str, Any]) -> Tuple[Alert, str]:
    """Guarda una detección. Devuelve la alerta y «nueva», «repetida» o «silenciada»."""
    db, ahora, tipo = servicio.db, datetime.utcnow(), _tipo(metadata)
    # Dos lotes a la vez del mismo aparato no deben crear dos incidentes.
    db.query(Device.id).filter(Device.id == device_id).with_for_update().first()
    anteriores = [a for a in db.query(Alert)
                  .filter(Alert.device_id == device_id, Alert.alert_type == AlertType.MALICIOUS_TRAFFIC)
                  .filter((ultima_vez_sql() >= ahora - VENTANA)
                          | (Alert.verdict_at >= ahora - timedelta(hours=settings.false_alarm_quiet_hours)))
                  .order_by(Alert.id.desc())
                  if _tipo(a.alert_metadata) == tipo]

    abierta = next((a for a in anteriores if a.status in ABIERTAS and ultima_vez(a) >= ahora - VENTANA), None)
    if abierta:
        _repetir(servicio, abierta, metadata, ahora)
        return abierta, "repetida"

    calma = ahora - timedelta(hours=settings.false_alarm_quiet_hours)
    falsa = next((a for a in anteriores if a.status == AlertStatus.FALSE_POSITIVE
                  and a.verdict == FALSA_ALARMA and a.verdict_at and a.verdict_at > calma), None)
    if falsa:
        falsa.occurrences += 1
        falsa.last_seen = ahora
        falsa.alert_metadata = {**(falsa.alert_metadata or {}),
                                "tras_responder": (falsa.alert_metadata or {}).get("tras_responder", 0) + 1}
        db.flush()
        return falsa, "silenciada"

    return servicio.create_alert(device_id=device_id, alert_type="malicious_traffic", title=title,
                                 description=description, metadata=metadata), "nueva"


def _repetir(servicio, alerta: Alert, metadata: Dict[str, Any], ahora: datetime) -> None:
    alerta.occurrences += 1
    alerta.last_seen = ahora
    meta = alerta.alert_metadata = _sumar(alerta.alert_metadata or {}, metadata)
    alerta.title, alerta.description = titulo(meta), descripcion(meta)
    if alerta.occurrences >= REPETIDO and alerta.severity != AlertSeverity.CRITICAL:
        alerta.severity = AlertSeverity.CRITICAL
        alerta.priority = max(alerta.priority or 0, servicio._calculate_priority(
            "critical", alerta.device_id, "malicious_traffic", meta))
        servicio.db.flush()
        servicio.notificar(alerta)      # empeoró: un aviso más, no uno por repetición
    servicio.db.flush()


def responder(alerta: Alert, respuesta: str) -> None:
    """Qué fue, según la casa. Se puede cambiar de idea."""
    ahora = datetime.utcnow()
    alerta.verdict, alerta.verdict_at = respuesta, ahora
    if not alerta.acknowledged:
        alerta.acknowledged, alerta.acknowledged_at = True, ahora
    if respuesta == FALSA_ALARMA:
        alerta.status, alerta.resolved = AlertStatus.FALSE_POSITIVE, True
        alerta.resolved_at = alerta.resolved_at or ahora
    elif alerta.status != AlertStatus.RESOLVED:     # si estaba como falsa alarma, se reabre
        alerta.status, alerta.resolved, alerta.resolved_at = AlertStatus.ACKNOWLEDGED, False, None
    de, a = ("pending", "dismissed") if respuesta == FALSA_ALARMA else ("dismissed", "pending")
    if respuesta == FALSA_ALARMA or not alerta.resolved:
        for r in alerta.recommendations:
            if r.status == de and (de == "pending" or (r.rec_metadata or {}).get("por_falsa_alarma")):
                r.status = a
                r.rec_metadata = {**(r.rec_metadata or {}), "por_falsa_alarma": a == "dismissed"}


def resumen(alerta) -> Dict[str, Any]:
    """Lo que el panel necesita para contar el incidente."""
    ultima = ultima_vez(alerta)
    return {"occurrences": alerta.occurrences or 1,
            "last_seen": ultima.isoformat() if ultima else None,
            "ongoing": bool(ultima and alerta.status in ABIERTAS and se_puede_juzgar(alerta)
                            and datetime.utcnow() - ultima < ACTIVO),
            "verdict": alerta.verdict,
            "can_judge": se_puede_juzgar(alerta)}

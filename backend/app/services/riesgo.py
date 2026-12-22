"""Nivel de riesgo de un aparato y de la casa.

Qué cuenta:
- Fallas comprobadas (el aparato tiene una versión afectada). Pesan según su gravedad,
  desde dónde se pueden atacar y si alguien las está usando de verdad.
- Ataques detectados sin resolver. Pesan menos con los días si no se repiten.
- Que nadie en casa reconozca el aparato, o que esté marcado como sospechoso.

Qué no cuenta: las fallas posibles. Se muestran como pendientes de comprobar. Tampoco
que el aparato lleve días apagado.

Cada motivo es un número entre 0 y 1. Se combinan como probabilidades (1 - producto de
los complementos) y, dentro de cada grupo, el segundo vale la mitad, el tercero la
cuarta parte... Así manda lo más grave, y muchos avisos leves no suman un «crítico».

Los pesos son un criterio de prudencia, no una probabilidad medida.
"""
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from app.models.alert import AlertStatus, AlertType
from app.models.device import DeviceStatus

GRAVEDAD = {"critical": 0.40, "high": 0.25, "medium": 0.10, "low": 0.03}
# Vector CVSS: desde internet, desde el wifi, con acceso al aparato, tocándolo.
ALCANCE = {"N": 1.0, "A": 0.8, "L": 0.4, "P": 0.2}
ATAQUE = {"critical": 0.75, "high": 0.55, "medium": 0.30, "low": 0.10}
EN_USO = 0.75             # se está explotando (catálogo de CISA)
EPSS_ALTO = 0.10          # probabilidad de explotación en 30 días (FIRST)
DESCONOCIDO = 0.35
ESTADO = {DeviceStatus.BLOCKED: 0.20, DeviceStatus.QUARANTINED: 0.20, DeviceStatus.SUSPICIOUS: 0.15}

CRITICO, ADVERTENCIA, ATENCION = 70, 40, 15


def _minus(valor: Any) -> str:
    return str(getattr(valor, "value", valor) or "").lower()


def abierta(dv) -> bool:
    return _minus(dv.status) == "open"


def comprobada(dv) -> bool:
    """La versión está afectada, o la asoció una persona. Lo demás es «posible»."""
    nota = dv.notes or ""
    return not nota.startswith("Correlación automática") or "coincidencia: version" in nota


def alcance(vuln) -> str:
    m = re.search(r"\bAV:([NALP])", vuln.cvss_vector or "")
    return m[1] if m else "N"


def peso_falla(vuln) -> float:
    a = alcance(vuln)
    p = GRAVEDAD.get(_minus(vuln.severity), 0.0) * ALCANCE[a]
    if (vuln.epss or 0) >= EPSS_ALTO:
        p *= 1.5
    if vuln.exploited_since and a in "NA":
        p = max(p, EN_USO)
    return min(p, 0.9)


def orden_urgencia(vuln) -> tuple:
    """Primero las que ya se usan, luego las más probables, luego las más graves."""
    return (vuln.exploited_since is not None, vuln.epss or 0, vuln.cvss_score or 0)


def _peso_ataque(alerta, ahora: datetime) -> float:
    dias = (ahora - (alerta.last_seen or alerta.created_at or ahora)).days
    return ATAQUE.get(_minus(alerta.severity), 0.0) * (0.25 if dias > 30 else 0.5 if dias > 7 else 1.0)


def _juntar(pesos: Iterable[float]) -> float:
    resto = 1.0
    for i, p in enumerate(sorted(pesos, reverse=True)):
        resto *= 1 - p * 0.5 ** i
    return 1 - resto


def evaluar(device, ahora: Optional[datetime] = None) -> Dict[str, Any]:
    ahora = ahora or datetime.utcnow()
    abiertas = [dv for dv in device.vulnerabilities if abierta(dv) and dv.vulnerability]
    fallas = [dv.vulnerability for dv in abiertas if comprobada(dv)]
    posibles = [dv.vulnerability for dv in abiertas if not comprobada(dv)]
    activas = [a for a in device.alerts if a.status in (AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED)]
    # Las fallas ya cuentan por sí mismas, y el aviso de «desconocido» también.
    ataques = [a for a in activas if a.alert_type != AlertType.VULNERABILITY_FOUND
               and (a.alert_metadata or {}).get("origen") != "reconocimiento"
               and _peso_ataque(a, ahora) > 0]
    desconocido = ((device.device_metadata or {}).get("reconocimiento") or {}).get("estado") == "desconocido"

    grupos = [_juntar(peso_falla(v) for v in fallas), _juntar(_peso_ataque(a, ahora) for a in ataques),
              DESCONOCIDO if desconocido else 0.0, ESTADO.get(device.status, 0.0)]
    resto = 1.0
    for g in grupos:
        resto *= 1 - g
    puntos = round(100 * (1 - resto), 1)

    motivos: List[str] = []
    hacer: List[str] = []
    en_uso = [v for v in fallas if v.exploited_since]
    if ataques:
        motivos.append(_n(len(ataques), "ataque o comportamiento raro sin resolver", "ataques o comportamientos raros sin resolver"))
        hacer.append("Mira sus alertas. Si no es algo que hayas hecho tú, desconéctalo mientras lo revisas.")
    if desconocido:
        motivos.append("Nadie en casa lo reconoce")
        hacer.append("Pregunta en casa de quién es. Si no es de nadie, cambia la contraseña del wifi.")
    if fallas:
        motivos.append(_n(len(fallas), "falla comprobada", "fallas comprobadas")
                       + (f", {len(en_uso)} con ataques reales conocidos" if en_uso else ""))
        hacer.append("Actualiza su software desde su aplicación. Si el fabricante ya no publica actualizaciones, "
                     "desconéctalo de internet o cámbialo.")
    if posibles:
        urgente = any(v.exploited_since or (v.epss or 0) >= EPSS_ALTO for v in posibles)
        motivos.append(_n(len(posibles), "falla posible, sin comprobar", "fallas posibles, sin comprobar"))
        hacer.append(("Compruébalo pronto: alguna de las posibles es de las que se suelen atacar. " if urgente else "")
                     + "Abre su aplicación y busca actualizaciones. Si te dice la versión, apúntala en «Corregir datos»; "
                       "si ya está actualizado, pulsa «Ya está al día».")
    if device.status in ESTADO:
        motivos.append("Está marcado como sospechoso o apartado")
    if not motivos and not device.model:
        motivos.append("No se sabe el modelo, así que no se pueden buscar sus fallas")

    nivel = ("CRITICAL" if puntos >= CRITICO else "WARNING" if puntos >= ADVERTENCIA
             else "ATTENTION" if puntos >= ATENCION or fallas or posibles or ataques else "HEALTHY")
    return {"puntos": puntos, "nivel": nivel, "motivos": motivos, "que_hacer": hacer,
            "comprobadas": len(fallas), "posibles": len(posibles), "alertas": len(activas)}


def _n(n: int, uno: str, varios: str) -> str:
    return f"{n} {uno if n == 1 else varios}"


def seguridad_de_la_casa(riesgos: Iterable[float]) -> int:
    """100 = sin riesgos. Manda el aparato más débil: por él se entra a la red."""
    return round(100 * (1 - _juntar(r / 100 for r in riesgos)))

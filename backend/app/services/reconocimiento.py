"""Reconocimiento de aparatos a partir de lo que ellos mismos anuncian en la red.

`identificar` es una función pura: recibe las pistas de un aparato y devuelve una
propuesta (fabricante, modelo, tipo) con los motivos. Siempre es una propuesta: la
persona la confirma o la corrige en el panel.
"""
import gzip
import re
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.alert import Alert, AlertSeverity, AlertStatus, AlertType
from app.models.device import Device, DeviceStatus

LISTA_IEEE = Path(__file__).resolve().parents[1] / "data" / "fabricantes_mac.tsv.gz"

POR_CONFIRMAR, CONFIRMADO, DESCONOCIDO = "por_confirmar", "confirmado", "desconocido"

TIPOS = {
    "camera": "cámara", "router": "router", "gateway": "central del hogar", "switch": "interruptor",
    "light": "bombilla", "smart_speaker": "altavoz", "smart_tv": "televisor", "phone": "móvil",
    "printer": "impresora", "thermostat": "termostato", "sensor": "sensor", "lock": "cerradura",
    "computer": "ordenador", "smart_device": "aparato inteligente", "unknown": "aparato",
}

# Nombre legal en la lista del IEEE -> marca con la que se conoce el aparato.
_MARCAS = [
    (r"^tp-?link", "TP-Link"), (r"^(philips lighting|signify)", "Philips"), (r"^sonos", "Sonos"),
    (r"^(shelly|allterco)", "Shelly"), (r"^espressif", "Espressif"), (r"^google", "Google"),
    (r"^nest labs", "Google"), (r"^amazon", "Amazon"), (r"^apple", "Apple"), (r"^samsung", "Samsung"),
    (r"^lg (electronics|innotek)", "LG"), (r"^xiaomi|^beijing xiaomi", "Xiaomi"), (r"^huawei", "Huawei"),
    (r"^tuya", "Tuya"), (r"^d-?link", "D-Link"), (r"^hikvision|^hangzhou hikvision", "Hikvision"),
    (r"^(zhejiang )?dahua", "Dahua"), (r"^raspberry", "Raspberry Pi"),
]

_HOMEKIT = {"2": "gateway", "5": "light", "6": "lock", "7": "switch", "8": "switch", "9": "thermostat",
            "10": "sensor", "17": "camera", "26": "smart_speaker", "31": "smart_tv"}
_TAPO = {"C": "camera", "TC": "camera", "D": "camera", "P": "switch", "S": "switch", "L": "light",
         "H": "gateway", "T": "sensor"}
_SONOS = {"ZPS13": "One", "ZPS18": "One", "ZPS22": "One SL", "ZPS1": "Play:1", "ZPS14": "Beam", "ZPS17": "Move"}


@lru_cache(maxsize=1)
def _lista_ieee() -> Dict[str, str]:
    with gzip.open(LISTA_IEEE, "rt", encoding="utf-8") as f:
        return dict(linea.rstrip("\n").split("\t", 1) for linea in f)


def normalizar_mac(mac: str) -> Optional[str]:
    """MAC en minúsculas con dos puntos; None si no es la de un aparato concreto."""
    limpia = re.sub(r"[^0-9a-f]", "", (mac or "").lower())
    if len(limpia) != 12 or limpia == "0" * 12 or int(limpia[:2], 16) & 1:
        return None
    return ":".join(limpia[i:i + 2] for i in range(0, 12, 2))


def mac_aleatoria(mac: str) -> bool:
    """MAC inventada por el aparato, como hacen los móviles para no ser seguidos."""
    return bool(int(mac[:2], 16) & 2)


def fabricante_de(mac: str) -> Optional[str]:
    nombre = _lista_ieee().get(mac.replace(":", "")[:6])
    if not nombre:
        return None
    for patron, marca in _MARCAS:
        if re.search(patron, nombre, re.I):
            return marca
    return nombre[:80]


def _separar(nombre: str) -> str:
    """Pro4PM -> Pro 4PM."""
    return re.sub(r"(?<=[a-z])(?=[A-Z0-9])", " ", nombre)


def identificar(o: Dict[str, Any]) -> Dict[str, Any]:
    mac = o["mac"]
    hostname = o.get("hostname") or ""
    servicios = {s.lower() for s in o.get("services") or []}
    txt = {str(k).lower(): str(v) for k, v in (o.get("txt") or {}).items()}
    ssdp = o.get("ssdp_server") or ""
    clase = (o.get("dhcp_vendor") or "").lower()
    marca = fabricante_de(mac)
    motivos: List[str] = []
    if marca:
        motivos.append(f"la dirección física (MAC) es de {marca}")
    p: Dict[str, Any] = {"manufacturer": marca, "model": None, "device_type": None, "firmware_version": None}

    def es(motivo: str, **datos) -> None:
        p.update({k: v for k, v in datos.items() if v})
        motivos.append(motivo)

    sonos = re.search(r"Sonos/([\w.\-]+)\s*\((ZP\w+)\)", ssdp)
    tapo = re.match(r"(?:Tapo[_-])?(TC|[CDPSLHT])(\d{3}[A-Z]?)(?:[_-]|$)", hostname, re.I)
    if "_shelly._tcp" in servicios:
        es("se anuncia como Shelly", manufacturer="Shelly", device_type="switch",
           model=_separar(txt.get("app", "")), firmware_version=txt.get("ver"))
    elif "_hue._tcp" in servicios or "IpBridge/" in ssdp:
        es("se anuncia como puente Hue", manufacturer="Philips", device_type="gateway", model="Hue Bridge")
    elif sonos:
        es("se anuncia como altavoz Sonos", manufacturer="Sonos", device_type="smart_speaker",
           model=_SONOS.get(sonos[2]), firmware_version=sonos[1])
    elif marca == "TP-Link" and tapo:
        letra = tapo[1].upper()
        es(f"se llama «{hostname}» en la red", device_type=_TAPO[letra], model=f"Tapo {letra}{tapo[2].upper()}")
    elif "_googlecast._tcp" in servicios:
        md = txt.get("md", "")
        altavoz = re.search(r"home|nest (mini|audio)|speaker", md, re.I)
        es("acepta que le envíen vídeo o música (Google Cast)", model=md,
           device_type="smart_speaker" if altavoz else "smart_tv",
           manufacturer="Google" if re.match(r"chromecast|google|nest", md, re.I) else None)
    elif "_hap._tcp" in servicios:
        es("se anuncia para HomeKit", model=txt.get("md"), device_type=_HOMEKIT.get(txt.get("ci", ""), "smart_device"))
    elif servicios & {"_ipp._tcp", "_ipps._tcp", "_printer._tcp"}:
        es("se anuncia como impresora", device_type="printer", model=txt.get("ty"))
    elif "InternetGatewayDevice" in (o.get("ssdp_type") or ""):
        es("se anuncia como la salida a internet", device_type="router")
    elif "_androidtvremote2._tcp" in servicios:
        es("se anuncia como televisor Android", device_type="smart_tv")
    elif clase.startswith("android-dhcp") or re.search(r"iphone|galaxy|redmi|android", hostname, re.I):
        es("pide conexión como lo hace un móvil", device_type="phone")
    elif "_esphomelib._tcp" in servicios:
        es("usa ESPHome", device_type="smart_device")
    elif mac_aleatoria(mac):
        es("usa una dirección física cambiante, como los móviles", device_type="phone")

    for campo in ("model", "firmware_version"):
        p[campo] = (p[campo] or "").strip()[:100] or None
    p["device_type"] = p["device_type"] or "unknown"
    p["reasons"] = motivos
    p["name"] = _nombre(p, hostname)
    return p


def _nombre(p: Dict[str, Any], hostname: str) -> str:
    if p["model"]:
        marca = p["manufacturer"] or ""
        return p["model"] if p["model"].lower().startswith(marca.lower()) else f"{marca} {p['model']}"
    if hostname:
        return hostname[:100]
    tipo = TIPOS[p["device_type"]].capitalize()
    return f"{tipo} {p['manufacturer']}" if p["manufacturer"] else f"{tipo} sin identificar"


# ── inventario ───────────────────────────────────────────────────────────────

def ficha(device: Device) -> Dict[str, Any]:
    return dict((device.device_metadata or {}).get("reconocimiento") or {})


def guardar_ficha(device: Device, **cambios: Any) -> None:
    # Diccionario nuevo: los cambios dentro de otro anidado no se guardarían.
    device.device_metadata = {**(device.device_metadata or {}), "reconocimiento": {**ficha(device), **cambios}}


def registrar(db: Session, o: Dict[str, Any], simulado: bool = False) -> Optional[Dict[str, Any]]:
    """Añade el aparato o pone al día el que ya estaba. None si la MAC no sirve.

    Lo que la persona confirmó no se cambia; la versión de software sí, porque la
    dice el propio aparato y cambia al actualizarse.
    """
    mac = normalizar_mac(o["mac"])
    if mac is None:
        return None
    p = identificar({**o, "mac": mac})
    ip = o.get("ip")
    device = db.query(Device).filter(func.lower(Device.mac_address) == mac).first()
    if device is None and ip and not simulado:
        # Añadido a mano sin MAC (se le inventó una): es este mismo aparato.
        device = next((d for d in db.query(Device).filter(Device.ip_address == ip)
                       if (d.device_metadata or {}).get("mac_inventada")), None)
        if device:
            device.mac_address = mac
            device.device_metadata = {k: v for k, v in device.device_metadata.items() if k != "mac_inventada"}
    nuevo = device is None
    if nuevo:
        device = Device(mac_address=mac, hostname=p["name"], status=DeviceStatus.ACTIVE, risk_score=0.0)
        db.add(device)
        guardar_ficha(device, estado=POR_CONFIRMAR, simulado=simulado)
    estado = ficha(device).get("estado")
    antes = (device.manufacturer, device.model, device.firmware_version)

    if ip:
        # La IP cambió de aparato: el anterior ya no la tiene.
        for otro in db.query(Device).filter(Device.ip_address == ip, Device.mac_address != device.mac_address):
            if ficha(otro):
                otro.ip_address = None
        device.ip_address = ip
    device.last_seen = datetime.utcnow()
    if estado == POR_CONFIRMAR:
        for campo in ("manufacturer", "model"):
            if p[campo]:
                setattr(device, campo, p[campo])
        if p["device_type"] != "unknown" or not device.device_type:
            device.device_type = p["device_type"]
        if p["model"]:
            device.hostname = p["name"]
        if len(p["reasons"]) >= len(ficha(device).get("motivos") or []):
            guardar_ficha(device, motivos=p["reasons"])
    # Solo si el modelo guardado es el que anuncia: la versión es de ese modelo.
    if p["firmware_version"] and (device.model or "").lower() == (p["model"] or "").lower():
        device.firmware_version = p["firmware_version"]
    db.flush()
    cambio = nuevo or antes != (device.manufacturer, device.model, device.firmware_version)
    return {"device": device, "nuevo": nuevo, "buscar": necesita_busqueda(device, cambio)}


def necesita_busqueda(device: Device, cambio: bool) -> bool:
    """Busca fallas al conocer el modelo, si falló la vez anterior y cada semana."""
    if not (device.manufacturer and device.model):
        return False
    b = ficha(device).get("busqueda") or {}
    if cambio or not b:
        return True
    edad = datetime.utcnow() - datetime.fromisoformat(b["cuando"])
    return edad > (timedelta(days=7) if b["estado"] == "lista" else timedelta(minutes=10))


def responder(db: Session, device: Device, reconocido: bool) -> None:
    """La respuesta a «¿Lo reconoces?»."""
    guardar_ficha(device, estado=CONFIRMADO if reconocido else DESCONOCIDO)
    avisos = [a for a in device.alerts if (a.alert_metadata or {}).get("origen") == "reconocimiento"
              and a.status in (AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED)]
    if reconocido:
        for a in avisos:
            a.status, a.resolved, a.resolved_at = AlertStatus.RESOLVED, True, datetime.utcnow()
    elif not avisos:
        db.add(Alert(
            alert_type=AlertType.SUSPICIOUS_BEHAVIOR, severity=AlertSeverity.MEDIUM, device_id=device.id,
            title=f"Aparato que nadie reconoce: {device.hostname}",
            description=("Marcaste este aparato como desconocido. Pregunta en casa si es de alguien. Si no lo es, "
                         "cambia la contraseña del wifi: así se desconectará.\n\n"
                         f"Dirección IP: {device.ip_address or 'sin datos'}. MAC: {device.mac_address}."),
            status=AlertStatus.ACTIVE, acknowledged=False, resolved=False,
            alert_metadata={"origen": "reconocimiento"}))

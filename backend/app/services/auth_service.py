"""Contraseñas, sesiones y clave del programa de captura."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Optional

import jwt
from sqlalchemy.orm import Session

from app.config import DATOS, settings
from app.models.account import HOGAR, SOLO_VER, Account
from app.models.api_key import APIKey

ARCHIVO_CLAVE_SENSOR = DATOS / ".clave_sensor"
ARCHIVO_CLAVE_SESION = DATOS / ".clave_sesion"
CONTRASENA_MIN, CONTRASENA_MAX = 10, 200


# ── Contraseñas (scrypt, de la biblioteca estándar) ──────────────────────────

_N, _R, _P = 2**15, 8, 3
_scrypt_turnos = threading.Semaphore(2)   # cada cálculo usa 32 MB


def _scrypt(contrasena: str, sal: bytes, n: int, r: int, p: int) -> bytes:
    with _scrypt_turnos:
        return hashlib.scrypt(contrasena.encode(), salt=sal, n=n, r=r, p=p,
                              maxmem=256 * n * r, dklen=32)


def hash_contrasena(contrasena: str) -> str:
    sal = secrets.token_bytes(16)
    h = _scrypt(contrasena, sal, _N, _R, _P)
    return "$".join(["scrypt", str(_N), str(_R), str(_P),
                     base64.b64encode(sal).decode(), base64.b64encode(h).decode()])


def verificar_contrasena(contrasena: str, guardado: str) -> bool:
    try:
        _, n, r, p, sal, h = guardado.split("$")
        calculado = _scrypt(contrasena, base64.b64decode(sal), int(n), int(r), int(p))
        return hmac.compare_digest(calculado, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


# ── Cuentas ──────────────────────────────────────────────────────────────────

def cuenta(db: Session, kind: str = HOGAR) -> Optional[Account]:
    return db.query(Account).filter(Account.kind == kind).first()


def guardar_contrasena(db: Session, kind: str, contrasena: str) -> Account:
    """Crea la cuenta o cambia su contraseña; al cambiarla cierra sus sesiones."""
    c = cuenta(db, kind)
    if c is None:
        c = Account(kind=kind, password_hash=hash_contrasena(contrasena), session_version=_version_inicial())
        db.add(c)
    else:
        c.password_hash = hash_contrasena(contrasena)
        c.session_version += 1
    db.commit()
    return c


def _version_inicial() -> int:
    # No repetir versiones si el acceso «solo ver» se quita y se vuelve a crear:
    # una sesión antigua no debe valer con la cuenta nueva.
    return int(time.time())


def cuenta_por_contrasena(db: Session, contrasena: str) -> Optional[Account]:
    """Se entra solo con la contraseña: ella dice qué cuenta es."""
    encontrada = None
    for kind in (HOGAR, SOLO_VER):
        c = cuenta(db, kind)
        if c and verificar_contrasena(contrasena, c.password_hash) and encontrada is None:
            encontrada = c
    return encontrada


# ── Freno a los intentos fallidos (por dirección, en memoria) ────────────────

class Freno:
    LIBRES, BASE, MAXIMO, OLVIDO = 3, 30, 900, 3600

    def __init__(self):
        self._fallos: dict[str, tuple[int, float]] = {}
        self._cerrojo = threading.Lock()

    def espera(self, origen: str) -> int:
        """Segundos que faltan para poder volver a intentarlo."""
        with self._cerrojo:
            n, ultimo = self._fallos.get(origen, (0, 0.0))
        if n < self.LIBRES:
            return 0
        pausa = min(self.BASE * 2 ** min(n - self.LIBRES, 10), self.MAXIMO)
        return max(0, int(ultimo + pausa - time.monotonic() + 0.999))

    def fallo(self, origen: str) -> int:
        """Cuenta un intento y devuelve cuántos lleva seguidos."""
        ahora = time.monotonic()
        with self._cerrojo:
            self._fallos = {k: v for k, v in self._fallos.items() if ahora - v[1] < self.OLVIDO}
            n = self._fallos.get(origen, (0, 0))[0] + 1
            self._fallos[origen] = (n, ahora)
        return n

    def acierto(self, origen: str) -> None:
        with self._cerrojo:
            self._fallos.pop(origen, None)


freno = Freno()


# ── Sesiones (JWT) ───────────────────────────────────────────────────────────

def escribir_privado(ruta: Path, texto: str) -> None:
    """Escribe un archivo que solo puede leer su dueño."""
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(texto)
    os.chmod(ruta, 0o600)


@lru_cache(maxsize=1)
def clave_sesion() -> str:
    """SECRET_KEY o, si falta o es la del ejemplo, una propia de esta instalación."""
    if len(settings.secret_key) >= 32 and not settings.secret_key.startswith("your-secret-key"):
        return settings.secret_key
    if not ARCHIVO_CLAVE_SESION.exists():
        try:
            fd = os.open(ARCHIVO_CLAVE_SESION, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_urlsafe(48))
        except FileExistsError:   # la creó otro proceso a la vez
            pass
    clave = ARCHIVO_CLAVE_SESION.read_text().strip()
    if len(clave) < 32:
        raise RuntimeError(f"{ARCHIVO_CLAVE_SESION} está incompleto: bórrelo para generar otro")
    return clave


def crear_sesion(c: Account, recordar: bool) -> tuple[str, int]:
    """Devuelve el JWT y su duración en segundos."""
    dura = settings.session_days * 86400 if recordar else settings.jwt_expiration_minutes * 60
    ahora = int(time.time())
    token = jwt.encode({"sub": c.kind, "ver": c.session_version, "rec": recordar,
                        "iat": ahora, "exp": ahora + dura}, clave_sesion(), algorithm="HS256")
    return token, dura


def leer_sesion(db: Session, token: str) -> Optional[tuple[Account, dict]]:
    try:
        datos = jwt.decode(token, clave_sesion(), algorithms=["HS256"],
                           options={"require": ["exp", "iat", "sub"]})
    except jwt.InvalidTokenError:
        return None
    c = cuenta(db, datos["sub"])
    if c is None or c.session_version != datos.get("ver"):
        return None
    return c, datos


# ── Clave del programa de captura ────────────────────────────────────────────

def _huella(clave: str) -> str:
    # La clave es aleatoria (256 bits): basta SHA-256, no hace falta scrypt.
    return hashlib.sha256(clave.encode()).hexdigest()


def crear_clave_sensor(db: Session, nombre: str = "captura") -> str:
    """Genera una clave nueva y anula la anterior del mismo nombre.

    Solo se guarda su huella: la clave no se puede volver a consultar.
    """
    for vieja in db.query(APIKey).filter(APIKey.name == nombre, APIKey.is_active.is_(True)):
        vieja.is_active, vieja.revoked_at = False, datetime.utcnow()
    clave = "iot_" + secrets.token_urlsafe(32)
    db.add(APIKey(key=_huella(clave), name=nombre, owner="hogar", permissions=json.dumps(["sensor"])))
    db.commit()
    return clave


def validar_clave_sensor(db: Session, clave: str) -> Optional[APIKey]:
    k = db.query(APIKey).filter(APIKey.key == _huella(clave)).first()
    if k is None or not k.is_valid() or not k.has_permission("sensor"):
        return None
    if k.last_used_at is None or datetime.utcnow() - k.last_used_at > timedelta(minutes=1):
        k.last_used_at = datetime.utcnow()
    return k


# ── Primera contraseña desde otro equipo ─────────────────────────────────────

_codigo: Optional[str] = None


def codigo_inicial() -> str:
    """Se muestra en la ventana de la plataforma mientras no haya contraseña: prueba que
    quien la elige tiene acceso a la instalación. Cambia en cada arranque."""
    global _codigo
    if _codigo is None:
        _codigo = f"{secrets.randbelow(10**8):08d}"
    return _codigo


def codigo_valido(codigo: str) -> bool:
    limpio = "".join(c for c in codigo if c.isdigit())
    return hmac.compare_digest(limpio, codigo_inicial())

"""Acceso al panel: primera contraseña, entrada, salida y «solo ver»."""
import ipaddress
import time
from datetime import datetime
from typing import Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.models.account import HOGAR, SOLO_VER, Account
from app.services import auth_service as auth
from app.services.historial import anotar, quien_es
from app.utils.logger import setup_logger

logger = setup_logger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])

COOKIE = "iot_sesion"
LECTURA = {"GET", "HEAD", "OPTIONS"}

# Lo único que puede hacer el programa de captura con su clave.
RUTAS_SENSOR = {
    ("POST", "/api/traffic/analyze"),
    ("POST", "/api/traffic/analyze-batch"),
    ("GET", "/api/traffic/model-info"),
    ("GET", "/api/devices/"),
    ("POST", "/api/devices/discovered"),
    ("DELETE", "/api/devices/simulated"),
}


# ── Comprobaciones ───────────────────────────────────────────────────────────

def _mismo_origen(request: Request) -> None:
    """Rechaza cambios pedidos desde otra página web (CSRF)."""
    if request.method in LECTURA:
        return
    origen = request.headers.get("origin")
    ajeno = origen is not None and urlsplit(origen).netloc != request.headers.get("host")
    if ajeno or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise HTTPException(403, "Petición enviada desde otra página")


def _poner_cookie(request: Request, response: Response, c: Account, recordar: bool) -> None:
    token, dura = auth.crear_sesion(c, recordar)
    response.set_cookie(COOKIE, token, max_age=dura if recordar else None, path="/",
                        httponly=True, samesite="strict", secure=request.url.scheme == "https")


NOMBRES = {HOGAR: "hogar", SOLO_VER: "solo ver"}


def _origen(request: Request) -> str:
    if _desde_este_equipo(request):
        return "este equipo"
    return request.client.host if request.client else "?"


def _sesion(request: Request, db: Session):
    token = request.cookies.get(COOKIE)
    sesion = auth.leer_sesion(db, token) if token else None
    if sesion:
        quien_es(db, NOMBRES[sesion[0].kind], _origen(request))
    return sesion


def exigir_acceso(request: Request, response: Response, db: Session = Depends(get_db)) -> None:
    """Se aplica a todas las rutas de datos (ver main.py)."""
    clave = request.headers.get("x-api-key")
    if clave:
        if auth.validar_clave_sensor(db, clave) is None:
            raise HTTPException(401, "Clave no válida")
        if (request.method, request.url.path) not in RUTAS_SENSOR:
            raise HTTPException(403, "Esta clave solo sirve para enviar tráfico y aparatos detectados")
        quien_es(db, "captura", _origen(request))
        return
    sesion = _sesion(request, db)
    if sesion is None:
        raise HTTPException(401, "Hay que iniciar sesión")
    _mismo_origen(request)
    c, datos = sesion
    if c.kind == SOLO_VER and request.method not in LECTURA:
        raise HTTPException(403, "Este acceso es solo para ver")
    # Renovar a mitad de vida: quien la usa a menudo no tiene que volver a entrar.
    if time.time() > (datos["iat"] + datos["exp"]) / 2:
        _poner_cookie(request, response, c, bool(datos.get("rec")))


def acceso_previo(scope) -> Optional[tuple[int, str]]:
    """La misma comprobación, antes de leer una petición grande (ver Proteccion)."""
    db = SessionLocal()
    try:
        exigir_acceso(Request(scope), Response(), db)
    except HTTPException as e:
        return e.status_code, e.detail
    except OperationalError:
        return 503, "No se puede abrir la base de datos. Revisa la ventana donde se inició la plataforma."
    finally:
        db.close()
    return None


def exigir_hogar(request: Request, db: Session = Depends(get_db)) -> Account:
    sesion = _sesion(request, db)
    if sesion is None:
        raise HTTPException(401, "Hay que iniciar sesión")
    _mismo_origen(request)
    if sesion[0].kind != HOGAR:
        raise HTTPException(403, "Este acceso es solo para ver")
    return sesion[0]


def _desde_este_equipo(request: Request) -> bool:
    try:
        return ipaddress.ip_address(request.client.host).is_loopback
    except (AttributeError, ValueError):
        return False


def _verificar(request: Request, db: Session, comprobar, mensaje: str = "Contraseña incorrecta"):
    """Ejecuta `comprobar()` con freno a los intentos fallidos."""
    origen = request.client.host if request.client else "?"
    espera = auth.freno.espera(origen)
    if espera:
        raise HTTPException(429, f"Demasiados intentos. Espera {espera} segundos.",
                            headers={"Retry-After": str(espera)})
    fallos = auth.freno.fallo(origen)   # se cuenta antes: tampoco valen muchos intentos a la vez
    ok = comprobar()
    if not ok:
        logger.warning("Contraseña incorrecta desde %s", origen)
        if fallos >= auth.Freno.LIBRES:
            quien_es(db, "desconocida", _origen(request))
            anotar(db, "entrada_frenada", f"{fallos} intentos fallidos de entrar: se pausó la entrada")
            db.commit()   # el error de abajo desharía la anotación
        raise HTTPException(403, mensaje)
    auth.freno.acierto(origen)
    return ok


# ── Rutas ────────────────────────────────────────────────────────────────────

class Entrada(BaseModel):
    password: str = Field(max_length=auth.CONTRASENA_MAX)
    remember: bool = True


class Nueva(BaseModel):
    password: str = Field(min_length=auth.CONTRASENA_MIN, max_length=auth.CONTRASENA_MAX)


class Primera(Nueva):
    code: str = Field("", max_length=20)


class Cambio(Nueva):
    current: str = Field(max_length=auth.CONTRASENA_MAX)


@router.get("/status")
def estado(request: Request, db: Session = Depends(get_db)) -> dict:
    sesion = _sesion(request, db)
    datos = {"configured": auth.cuenta(db) is not None, "authenticated": sesion is not None}
    if not datos["configured"]:
        datos["needs_code"] = not _desde_este_equipo(request)
    if sesion:
        datos["read_only"] = sesion[0].kind == SOLO_VER
        if sesion[0].kind == HOGAR:
            datos["viewer_enabled"] = auth.cuenta(db, SOLO_VER) is not None
    return datos


@router.post("/setup", status_code=201)
def primera_contrasena(datos: Primera, request: Request, response: Response,
                       db: Session = Depends(get_db)) -> dict:
    """Crea la cuenta del hogar, una sola vez. Desde otro equipo pide el código de la instalación."""
    _mismo_origen(request)
    if auth.cuenta(db) is not None:
        raise HTTPException(409, "La contraseña ya está creada")
    if not _desde_este_equipo(request):
        _verificar(request, db, lambda: auth.codigo_valido(datos.code), "El código no es correcto")
    try:
        c = auth.guardar_contrasena(db, HOGAR, datos.password)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "La contraseña ya está creada")
    logger.info("Cuenta del hogar creada")
    quien_es(db, "hogar", _origen(request))
    anotar(db, "cuenta", "Se creó la contraseña del hogar")
    _poner_cookie(request, response, c, True)
    return {"authenticated": True, "read_only": False}


@router.post("/login")
def entrar(datos: Entrada, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    _mismo_origen(request)
    c = _verificar(request, db, lambda: auth.cuenta_por_contrasena(db, datos.password))
    c.last_login_at = datetime.utcnow()
    quien_es(db, NOMBRES[c.kind], _origen(request))
    anotar(db, "entrada", "Se inició sesión")
    _poner_cookie(request, response, c, datos.remember)
    return {"authenticated": True, "read_only": c.kind == SOLO_VER}


@router.post("/logout", status_code=204)
def salir(request: Request, response: Response) -> None:
    _mismo_origen(request)
    response.delete_cookie(COOKIE, path="/")


@router.post("/logout-all")
def salir_de_todos(request: Request, response: Response, c: Account = Depends(exigir_hogar),
                   db: Session = Depends(get_db)) -> dict:
    """Cierra las sesiones de los demás equipos y mantiene esta."""
    for kind in (HOGAR, SOLO_VER):
        otra = auth.cuenta(db, kind)
        if otra:
            otra.session_version += 1
    anotar(db, "cuenta", "Se cerró la sesión en los demás equipos")
    db.flush()
    _poner_cookie(request, response, c, True)
    return {"message": "Sesiones cerradas en los demás equipos"}


@router.post("/password")
def cambiar(datos: Cambio, request: Request, response: Response, c: Account = Depends(exigir_hogar),
            db: Session = Depends(get_db)) -> dict:
    _verificar(request, db, lambda: auth.verificar_contrasena(datos.current, c.password_hash))
    _distinta_de(db, SOLO_VER, datos.password)
    c = auth.guardar_contrasena(db, HOGAR, datos.password)
    anotar(db, "cuenta", "Se cambió la contraseña del hogar")
    _poner_cookie(request, response, c, True)
    return {"message": "Contraseña cambiada"}


@router.put("/viewer")
def activar_solo_ver(datos: Nueva, c: Account = Depends(exigir_hogar), db: Session = Depends(get_db)) -> dict:
    _distinta_de(db, HOGAR, datos.password)
    auth.guardar_contrasena(db, SOLO_VER, datos.password)
    anotar(db, "cuenta", "Se activó el acceso «solo ver» o se cambió su contraseña")
    return {"viewer_enabled": True}


@router.delete("/viewer")
def quitar_solo_ver(c: Account = Depends(exigir_hogar), db: Session = Depends(get_db)) -> dict:
    otra: Optional[Account] = auth.cuenta(db, SOLO_VER)
    if otra:
        db.delete(otra)
        anotar(db, "cuenta", "Se quitó el acceso «solo ver»")
        db.commit()
    return {"viewer_enabled": False}


def _distinta_de(db: Session, kind: str, contrasena: str) -> None:
    otra = auth.cuenta(db, kind)
    if otra and auth.verificar_contrasena(contrasena, otra.password_hash):
        raise HTTPException(400, "Las dos contraseñas deben ser distintas")

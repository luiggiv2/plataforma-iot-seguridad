"""Tratamiento uniforme de errores internos (Fase 8B.2).

Objetivo: que ninguna excepcion interna llegue al cliente. El cliente recibe un
mensaje generico estable mas un identificador; el detalle completo —incluido el
traceback— queda unicamente en el log del servidor, correlacionado por ese mismo
identificador.

No sustituye a `HTTPException`: los errores 4xx que el codigo eleva de forma
deliberada se conservan intactos, porque su detalle es informacion que el cliente
necesita para corregir su peticion.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import HTTPException

logger = logging.getLogger(__name__)

#: Mensaje publico. Estable e identico en todos los endpoints: no debe variar
#: segun la causa, para no permitir inferirla.
PUBLIC_ERROR_MESSAGE = "Error interno"


def new_error_id() -> str:
    """Identificador corto de incidencia, para correlacionar respuesta y log."""
    return str(uuid.uuid4())


def public_detail(error_id: str) -> str:
    """Texto publico que acompania a un error interno."""
    return f"{PUBLIC_ERROR_MESSAGE}. Referencia: {error_id}"


def log_internal_error(context: str, exc: BaseException, error_id: str) -> None:
    """Registra el detalle completo con su traceback, asociado al identificador.

    `context` describe la operacion (por ejemplo ``"listando alertas"``) para que
    el log siga siendo util sin necesidad de leer el traceback entero.
    """
    logger.exception(
        "[%s] Error interno en %s: %s: %s",
        error_id,
        context,
        type(exc).__name__,
        exc,
    )


def internal_error(context: str, exc: BaseException) -> HTTPException:
    """Registra la excepcion y devuelve la `HTTPException` 500 que debe elevarse.

    Uso::

        except HTTPException:
            raise
        except Exception as e:
            raise internal_error("listando alertas", e)
    """
    error_id = new_error_id()
    log_internal_error(context, exc, error_id)
    return HTTPException(status_code=500, detail=public_detail(error_id))


def safe_error_payload(context: str, exc: BaseException) -> str:
    """Texto seguro para respuestas parciales que deben conservar su estructura.

    Algunos endpoints devuelven un objeto con un campo de error en lugar de
    elevar una excepcion, porque el resto de la respuesta sigue siendo util. En
    esos casos se conserva la forma de la respuesta pero el texto se sustituye
    por el mensaje generico con identificador, y la excepcion se registra.
    """
    error_id = new_error_id()
    log_internal_error(context, exc, error_id)
    return public_detail(error_id)

"""Datos para abrir la plataforma desde el móvil."""
import base64
import io

import segno
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from app import casa
from app.api.auth import exigir_hogar

router = APIRouter(tags=["casa"])


@router.get("/api/casa", dependencies=[Depends(exigir_hogar)])
def conexion() -> dict:
    enlaces = casa.enlaces()
    if not enlaces:
        return {"active": False}
    dibujo = io.BytesIO()
    segno.make(enlaces[0], error="m").save(dibujo, kind="svg", scale=5, border=4, light="#fff")
    return {"active": True, "links": enlaces, "fingerprint": casa.huella(),
            "qr": "data:image/svg+xml;base64," + base64.b64encode(dibujo.getvalue()).decode()}


@router.get("/casa.crt", include_in_schema=False)
def certificado():
    """El certificado de la casa. Es público: no contiene ninguna clave."""
    if casa.puerto is None or not casa.CA.exists():
        raise HTTPException(404, "La plataforma no está abierta a la red de casa")
    return FileResponse(casa.CA, media_type="application/x-x509-ca-cert", filename="plataforma-iot-casa.crt")

"""Límites de las peticiones y cabeceras de seguridad."""
import ipaddress
import json
import threading
import time
from urllib.parse import urlsplit

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import PlainTextResponse

MB = 1024 * 1024
CUERPO_MAX = 1 * MB
# A partir de este tamaño se comprueba el acceso antes de leer la petición.
CUERPO_SIN_ACCESO = 64 * 1024
# Un lote de 10.000 flujos (el máximo) ocupa unos 19 MB.
CUERPO_MAX_LOTE = 32 * MB
RUTA_LOTE = "/api/traffic/analyze-batch"

# Los estilos en atributos (style="...") se permiten porque el panel los usa para
# colores y anchos; los scripts, solo desde archivos de la propia plataforma.
CSP = "; ".join([
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "manifest-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
])
CABECERAS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class Cupo:
    """Peticiones por minuto y cliente: un cubo que se rellena poco a poco."""

    def __init__(self, por_minuto: int):
        self.capacidad = float(por_minuto)
        self._cubos: dict[str, tuple[float, float]] = {}
        self._cerrojo = threading.Lock()

    def espera(self, cliente: str) -> int:
        """0 si puede pasar; si no, los segundos que debe esperar."""
        if self.capacidad <= 0:
            return 0
        ahora, ritmo = time.monotonic(), self.capacidad / 60
        with self._cerrojo:
            if len(self._cubos) > 10_000:   # olvidar a quien ya tiene el cubo lleno
                self._cubos = {k: v for k, v in self._cubos.items() if ahora - v[1] < 60}
            quedan, ultima = self._cubos.get(cliente, (self.capacidad, ahora))
            quedan = min(self.capacidad, quedan + (ahora - ultima) * ritmo)
            pasa = quedan >= 1
            self._cubos[cliente] = (quedan - 1 if pasa else quedan, ahora)
        return 0 if pasa else max(1, int((1 - quedan) / ritmo + 0.999))


class NombrePermitido:
    """Solo atiende con los nombres previstos o con una dirección IP.

    Evita el «DNS rebinding»: una web ajena que hace que su dominio apunte a este
    equipo. Una IP no se puede usar para eso, porque no es un nombre que se redirija.
    """

    def __init__(self, app, nombres: list[str]):
        self.app, self.nombres = app, {n.lower() for n in nombres}

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            nombre = (urlsplit("//" + Headers(scope=scope).get("host", "")).hostname or "").lower()
            if nombre not in self.nombres and not self._es_ip(nombre):
                return await PlainTextResponse("Invalid host header", status_code=400)(scope, receive, send)
        await self.app(scope, receive, send)

    @staticmethod
    def _es_ip(nombre: str) -> bool:
        try:
            ipaddress.ip_address(nombre)
            return True
        except ValueError:
            return False


class Proteccion:
    """Middleware ASGI: corta antes de leer el cuerpo y añade las cabeceras.

    `acceso(scope)` devuelve None si quien llama puede entrar, o (código, texto).
    FastAPI lee el cuerpo antes de comprobar el acceso; aquí se hace al revés con las
    peticiones grandes, para que nadie sin acceso ocupe memoria con ellas.
    """

    def __init__(self, app, por_minuto: int, acceso):
        self.app, self.acceso = app, acceso
        self.cupo = Cupo(por_minuto)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        api = scope["path"].startswith("/api/")

        async def enviar(mensaje):
            if mensaje["type"] == "http.response.start":
                cab = MutableHeaders(scope=mensaje)
                for nombre, valor in CABECERAS.items():
                    cab[nombre] = valor
                if api:
                    cab["Cache-Control"] = "no-store"
            await send(mensaje)

        rechazo = self._rechazo(scope) if api else None
        if api and not rechazo and int(Headers(scope=scope).get("content-length", "0")) > CUERPO_SIN_ACCESO:
            negado = await run_in_threadpool(self.acceso, scope)
            rechazo = negado and (*negado, {"connection": "close"})
        if rechazo:
            codigo, texto, extra = rechazo
            cuerpo = json.dumps({"detail": texto}, ensure_ascii=False).encode()
            cabeceras = {"content-type": "application/json", "content-length": str(len(cuerpo)), **extra}
            await enviar({"type": "http.response.start", "status": codigo,
                          "headers": [(k.encode(), v.encode()) for k, v in cabeceras.items()]})
            return await enviar({"type": "http.response.body", "body": cuerpo})
        await self.app(scope, receive, enviar)

    def _rechazo(self, scope):
        h = Headers(scope=scope)
        # El programa de captura tiene su propio cupo, aparte del panel
        quien = (scope.get("client") or ("?",))[0] + ("|captura" if "x-api-key" in h else "")
        espera = self.cupo.espera(quien)
        if espera:
            return 429, f"Demasiadas peticiones. Espera {espera} segundos.", {"retry-after": str(espera)}
        if "transfer-encoding" in h:
            return 411, "Falta indicar el tamaño de la petición", {"connection": "close"}
        maximo = CUERPO_MAX_LOTE if scope["path"] == RUTA_LOTE else CUERPO_MAX
        tamano = h.get("content-length", "0")
        if not tamano.isdigit() or int(tamano) > maximo:
            return 413, f"La petición supera el máximo de {maximo // MB} MB", {"connection": "close"}
        return None

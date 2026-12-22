"""
Aplicación Principal FastAPI - Plataforma de Detección IoT

Esta es la aplicación principal que integra todos los módulos:
- Dashboard principal
- Gestión de dispositivos
- Gestión de alertas
- Gestión de vulnerabilidades
- Gestión de recomendaciones
- Análisis de tráfico
"""

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from contextlib import asynccontextmanager
import logging
from datetime import datetime, timedelta
from pathlib import Path

from app import __version__
from app.config import proteger_env, settings
from app.database import SessionLocal, migrar
from app.services import auth_service
from app.api import auth, history, dashboard, devices, alerts, vulnerabilities, recommendations, notifications, traffic, evaluation
from app.api import casa as api_casa
from app.utils.proteccion import NombrePermitido, Proteccion
from app.utils.error_handling import log_internal_error, new_error_id, public_detail

# Configurar logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Gestión del ciclo de vida de la aplicación.
    Se ejecuta al iniciar y al cerrar la aplicación.
    """
    # Startup
    logger.info("🚀 Iniciando Plataforma de Detección IoT...")
    db_host = settings.database_url.split("@")[1] if "@" in settings.database_url else "configured"
    logger.info(f"📊 Base de datos: {db_host}")
    logger.info(f"🔧 Entorno: {settings.environment}")

    if proteger_env():
        logger.info("🔒 .env se podía leer desde otras cuentas de este equipo: ahora solo su dueño")

    # Crear tablas si no existen
    try:
        migrar()
        logger.info("✅ Base de datos al día")
        with SessionLocal() as db:
            if auth_service.cuenta(db) is None:
                c = auth_service.codigo_inicial()
                logger.info("🔑 Código para elegir la contraseña desde otro equipo: %s %s", c[:4], c[4:])
    except Exception as e:
        logger.error(f"❌ Error preparando la base de datos: {str(e)}")

    # Pre-cargar modelos ML para inferencia inmediata
    try:
        from app.api.traffic import TwoLevelPredictor
        predictor = TwoLevelPredictor.get_instance()
        logger.info("✅ Modelos ML cargados al inicio")
    except Exception as e:
        logger.warning(f"⚠️ No se pudieron cargar modelos ML al inicio: {str(e)}")

    # Recomendador de acciones en app.state (regla umbral; el DQN v3 no superó
    # la validación)
    try:
        from app.api.traffic import _load_recommender
        app.state.recommender = _load_recommender()
        logger.info("✅ Recomendador cargado: %s", app.state.recommender.policy_id)
    except Exception as e:
        logger.warning(f"⚠️ No se pudo crear el recomendador: {str(e)}")
        app.state.recommender = None

    # Iniciar scheduler de tareas periódicas (NVD + reintento de notificaciones)
    scheduler = None
    app.state.scheduler = None
    if settings.scheduler_enabled:
        try:
            from apscheduler.schedulers.background import BackgroundScheduler
            from app.tasks.nvd_sync import scheduled_nvd_sync
            from app.tasks.notification_retry import scheduled_notification_retry
            from app.tasks.retencion import scheduled_retention

            scheduler = BackgroundScheduler()
            scheduler.add_job(
                scheduled_nvd_sync,
                "interval",
                hours=settings.nvd_sync_interval_hours,
                id="nvd_sync",
                name="Sincronización NVD",
                replace_existing=True,
            )
            scheduler.add_job(
                scheduled_notification_retry,
                "interval",
                minutes=settings.notification_retry_interval_minutes,
                id="notification_retry",
                name="Reintento de notificaciones pendientes",
                replace_existing=True,
            )
            scheduler.add_job(
                scheduled_retention,
                "interval",
                hours=24,
                # También al poco de arrancar: el equipo de casa no está siempre encendido.
                next_run_time=datetime.now() + timedelta(minutes=2),
                id="retention",
                name="Borrado de datos antiguos",
                replace_existing=True,
            )
            scheduler.start()
            app.state.scheduler = scheduler
            logger.info(
                f"✅ Scheduler iniciado (NVD cada {settings.nvd_sync_interval_hours}h, "
                f"reintento de notificaciones cada {settings.notification_retry_interval_minutes}min)"
            )
        except Exception as e:
            logger.error(f"❌ Error iniciando scheduler: {str(e)}")

    yield

    # Shutdown
    if scheduler:
        scheduler.shutdown(wait=False)
        logger.info("🛑 Scheduler NVD detenido")
    app.state.scheduler = None
    logger.info("🛑 Cerrando Plataforma de Detección IoT...")


# Crear aplicación FastAPI
app = FastAPI(
    title="Plataforma de Detección de Tráfico Malicioso IoT",
    description="""
    ## Plataforma Integral para Detección de Amenazas en Dispositivos IoT
    
    Esta API proporciona endpoints para:
    
    ### 🎯 Funcionalidades Principales
    - **Dashboard**: Vista general del sistema con métricas en tiempo real
    - **Dispositivos**: Gestión de inventario de dispositivos IoT
    - **Alertas**: Sistema de alertas inteligentes basado en ML
    - **Vulnerabilidades**: Integración con NVD para CVEs
    - **Recomendaciones**: Motor de recomendaciones basado en IA
    - **Análisis de Tráfico**: Detección de tráfico malicioso con ML
    
    ### 🔐 Seguridad
    - Análisis en tiempo real y batch
    - Correlación automática dispositivos-CVEs
    - Clasificación inteligente de amenazas
    - Recomendaciones accionables
    
    ### 📊 Métricas y Estadísticas
    - Score de seguridad general
    - Estadísticas por dispositivo
    - Tendencias temporales
    - Análisis de riesgos
    """,
    version=__version__,
    lifespan=lifespan,
    docs_url=None,   # /docs se sirve con archivos propios (frontend/docs.html)
    redoc_url=None,
)

# Configurar CORS - DEBE IR ANTES de incluir los routers
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,  # Usar property en minúsculas
    # El panel se sirve desde este mismo servidor, así que ninguna otra página
    # necesita usar la sesión: las cookies no se aceptan desde otros orígenes.
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Requested-With"],
    expose_headers=["X-Process-Time"]
)

# Solo se atiende con los nombres previstos: evita que una web ajena llegue a la
# plataforma haciendo que su dominio apunte a este equipo (DNS rebinding).
app.add_middleware(
    NombrePermitido,
    nombres=[h.strip() for h in settings.allowed_hosts.split(",") if h.strip()],
)


# Middleware para logging de requests
@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Registra todas las peticiones HTTP."""
    start_time = datetime.now()
    
    # Procesar request
    response = await call_next(request)
    
    # Calcular tiempo de procesamiento
    process_time = (datetime.now() - start_time).total_seconds()
    
    # Log
    logger.info(
        f"{request.method} {request.url.path} - "
        f"Status: {response.status_code} - "
        f"Time: {process_time:.3f}s"
    )
    
    # Agregar header con tiempo de procesamiento
    response.headers["X-Process-Time"] = str(process_time)
    
    return response


# El último en añadirse es el primero en actuar: límites antes que nada, y las
# cabeceras de seguridad en todas las respuestas.
app.add_middleware(Proteccion, por_minuto=settings.rate_limit_per_minute, acceso=auth.acceso_previo)


# Base de datos caída mientras la plataforma está en marcha
@app.exception_handler(OperationalError)
async def base_no_disponible(request: Request, exc: OperationalError):
    error_id = new_error_id()
    log_internal_error(f"base de datos no disponible en {request.method} {request.url.path}", exc, error_id)
    return JSONResponse(status_code=503, content={
        "detail": "No se puede abrir la base de datos. Revisa la ventana donde se inició la plataforma.",
    })


# Manejador de errores global
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Maneja todas las excepciones no capturadas."""
    # Fase 8B.3: mismo contrato público que los routers (Fase 8B.2).
    # Las HTTPException legítimas no pasan por aquí: FastAPI las gestiona con su
    # propio manejador, de modo que los 4xx conservan su detalle.
    error_id = new_error_id()
    log_internal_error(f"petición no controlada {request.method} {request.url.path}", exc, error_id)

    return JSONResponse(
        status_code=500,
        content={"detail": public_detail(error_id)},
    )


# Routers de la API. Todos exigen haber entrado, salvo auth (que es la entrada).
PROTEGIDO = [Depends(auth.exigir_acceso)]
app.include_router(auth.router)
app.include_router(history.router)
app.include_router(api_casa.router)
app.include_router(dashboard.router, dependencies=PROTEGIDO)
app.include_router(devices.router, dependencies=PROTEGIDO)
app.include_router(alerts.router, dependencies=PROTEGIDO)
app.include_router(vulnerabilities.router, dependencies=PROTEGIDO)
app.include_router(recommendations.router, dependencies=PROTEGIDO)
app.include_router(notifications.router, dependencies=PROTEGIDO)
app.include_router(traffic.router, dependencies=PROTEGIDO)
app.include_router(evaluation.router, dependencies=PROTEGIDO)


# Panel web: páginas, estilos y scripts. No contienen datos; los piden a la API.
PANEL = Path(__file__).resolve().parents[2] / "frontend"
app.mount("/css", StaticFiles(directory=PANEL / "css"), name="css")
app.mount("/lib", StaticFiles(directory=PANEL / "lib"), name="lib")
app.mount("/iconos", StaticFiles(directory=PANEL / "iconos"), name="iconos")
app.mount("/js", StaticFiles(directory=PANEL / "js"), name="js")


@app.get("/", include_in_schema=False)
def inicio():
    return RedirectResponse("/index.html")


@app.get("/manifest.webmanifest", include_in_schema=False)
def manifiesto():
    return FileResponse(PANEL / "manifest.webmanifest", media_type="application/manifest+json")


@app.get("/docs", include_in_schema=False)
def docs():
    return RedirectResponse("/docs.html")


def _pagina(archivo: Path):
    return lambda: FileResponse(archivo, headers={"Cache-Control": "no-cache"})


for _archivo in sorted(PANEL.glob("*.html")):
    app.add_api_route(f"/{_archivo.name}", _pagina(_archivo), include_in_schema=False)


@app.get("/health")
def liveness_check():
    """**Liveness** (Fase 8B.3): ¿puede el proceso responder?

    No consulta base de datos, modelos, recomendador ni scheduler: un componente caído no
    debe hacer que el proceso parezca muerto. Para el estado de las dependencias
    existe `/api/ready`.
    """
    return {
        "status": "alive",
        "timestamp": datetime.now().isoformat(),
        "version": __version__,
    }


def _readiness_payload(request: Request) -> tuple[dict, int]:
    """Estado integral. No ejecuta inferencia."""
    componentes: dict[str, str] = {}
    referencias: dict[str, str] = {}   # solo para fallos CON excepcion

    # ── Base de datos ────────────────────────────────────────────
    try:
        from app.database import SessionLocal
        from sqlalchemy import text
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            componentes["database"] = "available"
        finally:
            db.close()
    except Exception as e:
        error_id = new_error_id()
        log_internal_error("readiness: comprobando la base de datos", e, error_id)
        componentes["database"] = "unavailable"
        referencias["database"] = error_id

    # ── Predictor ML ─────────────────────────────────────────────
    # Tras 8B.2R la carga es íntegra y atómica: o están los 10 artefactos v4-c
    # verificados, o no hay predictor. No existe el estado «L1 sí, L2 no».
    try:
        from app.api.traffic import TwoLevelPredictor
        predictor = TwoLevelPredictor.get_instance()
        componentes["ml_models"] = "available" if predictor._loaded else "unavailable"
    except Exception as e:
        error_id = new_error_id()
        log_internal_error("readiness: verificando los modelos ML", e, error_id)
        componentes["ml_models"] = "unavailable"
        referencias["ml_models"] = error_id

    # ── Recomendador: informativo, nunca bloquea ─────────────────
    componentes["recommender"] = (
        "available" if getattr(request.app.state, "recommender", None) else "unavailable"
    )

    # ── Scheduler ────────────────────────────────────────────────
    if not settings.scheduler_enabled:
        componentes["scheduler"] = "disabled"
    else:
        sched = getattr(request.app.state, "scheduler", None)
        running = bool(sched and getattr(sched, "running", False))
        componentes["scheduler"] = "available" if running else "unavailable"

    criticos_ok = (
        componentes["database"] == "available"
        and componentes["ml_models"] == "available"
    )
    if not criticos_ok:
        status, code = "unavailable", 503
    elif (
        componentes["recommender"] == "unavailable"
        or componentes["scheduler"] == "unavailable"
    ):
        status, code = "degraded", 200
    else:
        status, code = "ready", 200

    payload = {
        "status": status,
        "timestamp": datetime.now().isoformat(),
        "components": componentes,
        "version": __version__,
        "notes": {
            "recommender": "regla umbral, informativa: su ausencia degrada, nunca bloquea",
            "automated_countermeasures": False,
        },
    }
    # Solo los componentes que fallaron CON excepcion llevan referencia. Si el
    # predictor simplemente no esta cargado, no se inventa ninguna.
    if referencias:
        payload["error_references"] = referencias
    return payload, code


@app.get("/api/ready")
def readiness_check(request: Request):
    """**Readiness** (Fase 8B.3): ¿puede la plataforma cumplir su función?"""
    payload, code = _readiness_payload(request)
    return JSONResponse(status_code=code, content=payload)


@app.get("/api/health", deprecated=True)
def legacy_health_check(request: Request):
    """**Heredado.** Alias de `/api/ready`, conservado por compatibilidad.

    Se mantiene para no romper clientes existentes. Los endpoints vigentes son
    `/health` (liveness) y `/api/ready` (readiness).
    """
    payload, code = _readiness_payload(request)
    payload["deprecated"] = True
    payload["use_instead"] = "/api/ready"
    return JSONResponse(status_code=code, content=payload)


@app.get("/api/info", dependencies=PROTEGIDO)
def api_info():
    """Información detallada de la API."""
    return {
        "name": "IoT Security Platform API",
        "version": __version__,
        "environment": settings.environment,
        "features": {
            "ml_analysis": True,
            "nvd_integration": True,
            "real_time_monitoring": True,
            # Fase 8B.3: la clave anterior `automated_recommendations` era ambigua.
            # Se desdobla para expresar a la vez que las recomendaciones se generan
            # de forma automática y que son puramente informativas.
            "recommendations_generated_automatically": True,
            "recommendations_informational_only": True,
            "automated_countermeasures": False,
            "recommender_controls_alerts": False,
            "device_correlation": True
        },
        "endpoints": {
            "dashboard": {
                "overview": "/api/dashboard/overview",
                "alerts": "/api/dashboard/alerts/recent",
                "devices": "/api/dashboard/devices/status",
                "recommendations": "/api/dashboard/recommendations/top",
                "vulnerabilities": "/api/dashboard/vulnerabilities/critical",
                "metrics": "/api/dashboard/metrics/timeline"
            },
            "devices": {
                "list": "/api/devices/",
                "details": "/api/devices/{device_id}",
                "vulnerabilities": "/api/devices/{device_id}/vulnerabilities",
                "alerts": "/api/devices/{device_id}/alerts",
                "traffic": "/api/devices/{device_id}/traffic",
                "recommendations": "/api/devices/{device_id}/recommendations"
            },
            "alerts": {
                "list": "/api/alerts/",
                "active": "/api/alerts/active",
                "statistics": "/api/alerts/statistics",
                "details": "/api/alerts/{alert_id}",
                "acknowledge": "/api/alerts/{alert_id}/acknowledge",
                "resolve": "/api/alerts/{alert_id}/resolve"
            },
            "vulnerabilities": {
                "list": "/api/vulnerabilities/",
                "critical": "/api/vulnerabilities/critical",
                "statistics": "/api/vulnerabilities/statistics",
                "details": "/api/vulnerabilities/{cve_id}",
                "affected_devices": "/api/vulnerabilities/{cve_id}/devices",
                "sync": "/api/vulnerabilities/sync",
                "search": "/api/vulnerabilities/search/{keyword}"
            },
            "recommendations": {
                "list": "/api/recommendations/",
                "pending": "/api/recommendations/pending",
                "top": "/api/recommendations/top",
                "statistics": "/api/recommendations/statistics",
                "details": "/api/recommendations/{recommendation_id}",
                "complete": "/api/recommendations/{recommendation_id}/complete",
                "generate": "/api/recommendations/generate/alert/{alert_id}"
            }
        },
        "documentation": {
            "swagger": "/docs",
            "openapi": "/openapi.json"
        }
    }


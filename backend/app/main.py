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

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
import logging
from datetime import datetime

from app.config import settings
from app.database import engine, Base
from app.api import dashboard, devices, alerts, vulnerabilities, recommendations, notifications, traffic, evaluation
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

    # Crear tablas si no existen
    try:
        Base.metadata.create_all(bind=engine)
        from app.database import ensure_enum_values
        ensure_enum_values()
        logger.info("✅ Tablas de base de datos verificadas/creadas")
    except Exception as e:
        logger.error(f"❌ Error creando tablas: {str(e)}")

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
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url="/redoc" if settings.environment != "production" else None,
)

# Configurar CORS - DEBE IR ANTES de incluir los routers
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,  # Usar property en minúsculas
    # Fase 8B.3: sin autenticación, cookies de sesión ni credenciales HTTP,
    # allow_credentials no aporta nada y amplía la superficie. Reevaluar antes
    # de una futura autenticación o publicación en red.
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Requested-With"],
    expose_headers=["X-Process-Time"]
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


# Incluir routers de la API
app.include_router(dashboard.router)
app.include_router(devices.router)
app.include_router(alerts.router)
app.include_router(vulnerabilities.router)
app.include_router(recommendations.router)
app.include_router(notifications.router)
app.include_router(traffic.router)
app.include_router(evaluation.router)


# Endpoints raíz
@app.get("/")
def root():
    """Endpoint raíz con información de la API."""
    return {
        "name": "Plataforma de Detección de Tráfico Malicioso IoT",
        "version": "1.0.0",
        "status": "operational",
        "timestamp": datetime.now().isoformat(),
        "endpoints": {
            "docs": "/docs",
            "redoc": "/redoc",
            "dashboard": "/api/dashboard",
            "devices": "/api/devices",
            "alerts": "/api/alerts",
            "vulnerabilities": "/api/vulnerabilities",
            "recommendations": "/api/recommendations",
            "traffic": "/api/traffic",
            "evaluation": "/api/evaluation"
        }
    }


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
        "version": "1.0.0",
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
        "version": "1.0.0",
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


@app.get("/api/info")
def api_info():
    """Información detallada de la API."""
    return {
        "name": "IoT Security Platform API",
        "version": "1.0.0",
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
            "redoc": "/redoc"
        }
    }


if __name__ == "__main__":
    import uvicorn
    
    logger.info("🚀 Iniciando servidor de desarrollo...")
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
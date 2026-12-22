"""
Configuración global de la aplicación IoT Security Platform
"""
import os
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional
from pathlib import Path


# En Docker la contraseña de la base está en un archivo, no en la configuración.
if _clave_base := os.environ.get("IOT_CLAVE_BASE"):
    os.environ.setdefault("DATABASE_URL", "postgresql://plataforma:"
                          f"{Path(_clave_base).read_text().strip()}@base:5432/plataforma")

# Claves y certificados de esta instalación. En Docker, un volumen que se conserva.
DATOS = Path(os.environ.get("IOT_DATOS") or Path(__file__).resolve().parents[1])
DATOS.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    """Configuración de la aplicación usando Pydantic Settings"""
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False
    )
    
    # ═══════════════════════════════════════════════════════════════
    # Database Configuration
    # ═══════════════════════════════════════════════════════════════
    database_url: str  # Requerido: configurar en .env (ej: postgresql://user:pass@host:5432/db)
    database_pool_size: int = 20
    database_max_overflow: int = 10
    
    # ═══════════════════════════════════════════════════════════════
    # NVD API Configuration
    # ═══════════════════════════════════════════════════════════════
    nvd_api_key: Optional[str] = None
    nvd_sync_interval_hours: int = 6
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_history_url: str = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
    
    # ═══════════════════════════════════════════════════════════════
    # ML Models Configuration
    # ═══════════════════════════════════════════════════════════════
    # Modelos v4-c (corrida final_v4c_20261130, contrato cicflow_v4b de 76
    # características), entrenados por Datasets_IoT/training_v4.
    # Si queda vacía, se usa <raíz>/Datasets_IoT/output_v4/runs/final_v4c_20261130
    ml_models_base_path: str = ""

    @property
    def ml_models_path(self) -> Path:
        """Ruta efectiva de la carpeta de la corrida v4-c."""
        if self.ml_models_base_path:
            return Path(self.ml_models_base_path).expanduser()
        # config.py está en backend/app/ → parents[2] = raíz del proyecto
        return (Path(__file__).resolve().parents[2] / "Datasets_IoT" / "output_v4"
                / "runs" / "final_v4c_20261130")
    
    # ═══════════════════════════════════════════════════════════════
    # Network Capture Configuration
    # ═══════════════════════════════════════════════════════════════
    capture_interface: str = "en0"
    capture_buffer_size: int = 1000
    capture_timeout: int = 30
    
    # ═══════════════════════════════════════════════════════════════
    # Security Configuration
    # ═══════════════════════════════════════════════════════════════
    # Firma las sesiones. Vacía o con el valor del ejemplo, la plataforma genera
    # una propia en backend/.clave_sesion.
    secret_key: str = ""
    jwt_algorithm: str = "HS256"  # heredado: siempre se usa HS256
    jwt_expiration_minutes: int = 60  # sesión sin «mantener la sesión abierta»
    session_days: int = 30  # sesión con «mantener la sesión abierta»
    # Nombres con los que se puede abrir la plataforma (cabecera Host)
    allowed_hosts: str = "localhost,127.0.0.1"
    # Peticiones por minuto a la API, por equipo (0 = sin límite)
    rate_limit_per_minute: int = 600
    allowed_origins: str = "http://localhost:3000,http://localhost:5173,http://localhost:8080,http://127.0.0.1:8080"
    
    @property
    def cors_origins(self) -> list[str]:
        """Parsear orígenes CORS permitidos"""
        return [origin.strip() for origin in self.allowed_origins.split(",")]
    
    # ═══════════════════════════════════════════════════════════════
    # Redis Configuration (optional)
    # ═══════════════════════════════════════════════════════════════
    redis_url: str = "redis://localhost:6379/0"
    redis_enabled: bool = False
    
    # ═══════════════════════════════════════════════════════════════
    # Logging Configuration
    # ═══════════════════════════════════════════════════════════════
    log_level: str = "INFO"
    log_file: str = "logs/iot_security.log"
    # Rotación de los archivos ACTIVOS (Fase 3C). Hasta entonces estos dos
    # valores existían pero nadie los leía: logger.py usaba FileHandler, que no
    # rota. Ahora los consume RotatingFileHandler.
    # Techo por logger = log_max_bytes * (1 + log_backup_count) ≈ 60 MiB.
    log_max_bytes: int = 10485760  # 10 MiB por archivo activo
    log_backup_count: int = 5  # copias .log.1 … .log.5
    # Interruptor del handler de archivo. La aplicación guarda logs por defecto;
    # la suite de pruebas lo desactiva vía la variable de entorno
    # LOG_FILE_ENABLED (ver tests/conftest.py) para no escribir en backend/logs/.
    log_file_enabled: bool = True
    
    # ═══════════════════════════════════════════════════════════════
    # Application Configuration
    # ═══════════════════════════════════════════════════════════════
    app_name: str = "IoT Security Platform"
    app_version: str = "2.0.0"
    environment: str = "development"  # development, staging, production
    debug: bool = False
    workers: int = 4
    
    # ═══════════════════════════════════════════════════════════════
    # Notification Configuration
    # ═══════════════════════════════════════════════════════════════
    notification_send_on_alert: bool = False  # Master switch for sending notifications on alert creation

    # Rutas /api/devices/{id}/block|unblock: solo cambian el estado en el inventario, no actúan
    # sobre la red. Desactivadas por defecto para no presentar un bloqueo como ejecutado.
    # El bloqueo real es trabajo futuro (ver SEGURIDAD.md).
    device_block_endpoints_enabled: bool = False
    notification_retry_interval_minutes: int = 5  # Reintento automático de notificaciones pendientes

    # SMTP (Gmail) Configuration
    smtp_enabled: bool = False
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""  # Gmail App Password
    smtp_from_email: str = ""
    smtp_to_email: str = ""  # Default recipient

    # Telegram Bot Configuration
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    # ═══════════════════════════════════════════════════════════════
    # Recommendation Configuration
    # ═══════════════════════════════════════════════════════════════
    auto_generate_recommendations: bool = True  # Auto-generate recommendations on alert creation

    # ═══════════════════════════════════════════════════════════════
    # Alert Configuration
    # ═══════════════════════════════════════════════════════════════
    # Días que se guardan los datos (0 = no borrar nunca). Lo que sigue abierto no se borra.
    retention_traffic_days: int = Field(90, ge=0)      # tráfico analizado
    retention_history_days: int = Field(365, ge=0)     # alertas cerradas e historial
    # Máximo de horas sin repetir un aviso marcado como falsa alarma: 1, 8 y 24 según se
    # confirma (services/incidentes.py). 0 = avisar siempre.
    false_alarm_quiet_hours: int = Field(24, ge=0)
    alert_retention_days: int = 90      # sin uso: se admite por los .env antiguos
    max_alerts_per_device: int = 100

    # ── Estrategias de control de alertas (reducción de ruido) ──
    # Umbral mínimo: % de flujos maliciosos en un batch para generar alerta
    # 50% separa ciclos de ataque real (>90%) de falsos positivos en tráfico
    # benigno GothAM (25-33%). Ajustar si el entorno cambia.
    alert_batch_threshold_pct: float = 50.0
    # Cooldown: segundos mínimos entre alertas del mismo dispositivo
    # Nota: el flag generate_alert ya evita alertas duplicadas por sub-batches,
    # así que este cooldown solo previene alertas de ciclos de captura consecutivos.
    # 15s es suficiente para permitir 1 alerta por ciclo del monitor GothAM.
    alert_cooldown_seconds: int = 15
    #
    # ── LEGACY / DEPRECADO — IGNORADO desde la Fase 8A ──────────────
    # `alert_dqn_min_action` gobernaba una tercera estrategia, «DQN filter», que
    # suprimía la alerta cuando el agente recomendaba una acción de id menor que
    # este valor. Con el default de 1, una recomendación de `monitor` impedía que
    # se creara la alerta del lote.
    #
    # La Fase 8A ELIMINÓ esa rama de `traffic.py::_should_generate_alert`. El
    # campo se conserva ÚNICAMENTE para que un `.env` antiguo que lo declare no
    # rompa el arranque (pydantic-settings corre con `extra=forbid`).
    #
    # **NO TIENE NINGÚN EFECTO OPERATIVO.** Ningún módulo lo consulta, y hay
    # pruebas estructurales que lo verifican. Cambiar su valor —a 1, a 4 o a
    # cualquier otro— no altera ninguna decisión de alerta. No se añadió ninguna
    # vía alternativa para reactivarlo: la creación de alertas depende solo de la
    # detección RF ∨ LightGBM, del umbral por lote, del cooldown, del flag
    # `generate_alert` y de la presencia de `device_id`.
    alert_dqn_min_action: int = 0

    # ── Umbral de confirmación de detección ──────────────────────
    # Se aplica sobre `malicious_probability` = 0.5*P_RF(mal) + 0.5*P_LGB(mal).
    # La clasificación final NO depende de este umbral: es binaria por regla OR
    # (RF o LGB detectan → malicious). El umbral solo marca `low_confidence`,
    # que envía la detección a la cola de revisión sin retener la decisión.
    # (El estado tripartito "unknown" se eliminó el 2026-07-08.)
    # Calibrado para GothAM: FP benignos quedan ~0.40, ataques conocidos ≥ 0.55
    classification_confidence_threshold: float = 0.50

    # ── Classification Review (cola de revisión del analista) ──────
    # Desde la Fase 3B estos tres umbrales se evalúan sobre `class_confidence`
    # —el soporte combinado del ensemble PARA LA CLASE FINAL—, no sobre
    # P(malicioso). Antes se comparaba P(malicioso) contra ellos, de modo que un
    # benigno con P(mal)=0.05 (95% de soporte benigno) se marcaba como "baja
    # confianza". Los valores no cambian; cambia qué magnitud se compara.
    # Flaggear si el soporte de la clase final < este valor
    review_low_confidence_threshold: float = 0.60
    # Flaggear benigno "borderline" si su soporte benigno < este valor
    review_borderline_benign_threshold: float = 0.80
    # Flaggear malicioso de alta confianza para auditoria/validacion
    review_high_confidence_malicious_threshold: float = 0.95

    # ═══════════════════════════════════════════════════════════════
    # Scheduler Configuration
    # ═══════════════════════════════════════════════════════════════
    scheduler_enabled: bool = True
    traffic_monitor_interval_seconds: int = 60
    
    # ═══════════════════════════════════════════════════════════════
    # IoT Keywords for NVD filtering
    # ═══════════════════════════════════════════════════════════════
    @property
    def iot_keywords(self) -> list[str]:
        """Keywords para filtrar CVEs relevantes a IoT"""
        return [
            "IoT", "camera", "router", "sensor", "smart device",
            "IP camera", "surveillance", "gateway", "hub",
            "thermostat", "doorbell", "lock", "switch",
            "smart home", "connected device", "embedded"
        ]
    
    # ═══════════════════════════════════════════════════════════════
    # Threat Levels Configuration
    # ═══════════════════════════════════════════════════════════════
    @property
    def threat_levels(self) -> dict[str, dict]:
        """Configuración de niveles de amenaza.

        `auto_action` es False en todos los niveles: **la plataforma no ejecuta
        contramedidas automáticas** (Fase 8B.3). La propiedad se conserva para no
        romper documentación existente, pero no tiene consumidores operativos.
        """
        return {
            "critical": {
                "color": "#dc2626",
                "priority": 1,
                "notification": True,
                "auto_action": False
            },
            "high": {
                "color": "#ea580c",
                "priority": 2,
                "notification": True,
                "auto_action": False
            },
            "medium": {
                "color": "#f59e0b",
                "priority": 3,
                "notification": True,
                "auto_action": False
            },
            "low": {
                "color": "#10b981",
                "priority": 4,
                "notification": False,
                "auto_action": False
            },
            "info": {
                "color": "#3b82f6",
                "priority": 5,
                "notification": False,
                "auto_action": False
            }
        }
    
    # NOTA: la información de los modelos cargados (niveles, clases, métricas)
    # la expone el predictor en runtime: GET /api/traffic/model-info


# Instancia global de configuración
settings = Settings()


# ═══════════════════════════════════════════════════════════════
# Funciones de utilidad
# ═══════════════════════════════════════════════════════════════

def proteger_env(ruta: Path = Path(".env")) -> bool:
    """Quita a las demás cuentas del equipo el acceso a .env, que guarda contraseñas.

    Devuelve True si lo ha cambiado. En Windows los permisos funcionan de otra forma.
    """
    try:
        if os.name != "posix" or not ruta.stat().st_mode & 0o077:
            return False
        ruta.chmod(0o600)
        return True
    except OSError:   # no hay .env (Docker) o es de otra cuenta
        return False


def get_settings() -> Settings:
    """Obtener instancia de configuración (útil para dependency injection)"""
    return settings


def validate_paths() -> dict[str, bool]:
    """Validar que la carpeta de la corrida v4-c y sus modelos existan"""
    base = settings.ml_models_path
    return {
        "models_base": base.exists(),
        "models": (base / "models").exists(),
        "configuracion_operativa": (base / "configuracion_operativa.json").exists(),
    }


def print_config_summary():
    """Imprimir resumen de configuración"""
    print("=" * 70)
    print(f"  {settings.app_name} v{settings.app_version}")
    print("=" * 70)
    print(f"  ML Models Path: {settings.ml_models_path}")
    print(f"  Database: {settings.database_url.split('@')[1] if '@' in settings.database_url else 'Not configured'}")
    print(f"  NVD API Key: {'Configured' if settings.nvd_api_key else 'Not configured'}")
    print(f"  Debug Mode: {settings.debug}")
    print(f"  Log Level: {settings.log_level}")
    print("=" * 70)
    
    # Validar rutas
    path_status = validate_paths()
    print("\n  Path Validation:")
    for path_name, exists in path_status.items():
        status = "✓" if exists else "✗"
        print(f"    {status} {path_name}")
    print("=" * 70)


if __name__ == "__main__":
    # Test de configuración
    print_config_summary()
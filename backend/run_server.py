#!/usr/bin/env python3
"""
Script para iniciar el servidor FastAPI

Uso:
    python run_server.py

O con opciones:
    python run_server.py --host 127.0.0.1 --port 8000 --reload

Sirve también el panel web. Por defecto escucha solo en 127.0.0.1 (uso local). Se entra
con contraseña, pero aún sin TLS: no exponerla en la red sin un proxy con TLS (ver
SEGURIDAD.md).

Protección scheduler/workers (Fase 9B.0)
----------------------------------------
El scheduler de tareas periódicas (sincronización NVD y reintento de
notificaciones) está **embebido en el proceso de la aplicación**: `lifespan()`
lo arranca cuando `settings.scheduler_enabled` es verdadero. Cada worker de
Uvicorn es un **proceso independiente**, de modo que ejecutar con varios workers
arrancaría un scheduler por proceso y las tareas se repetirían en paralelo.

Este script rechaza esa combinación **antes** de llamar a `uvicorn.run`. Es una
comprobación local de coherencia, **no** coordinación distribuida: no hay
locks, ni elección de líder, ni un scheduler externo. Invocar `uvicorn`
directamente elude esta validación.
"""

import uvicorn
import argparse
import sys
import os

# Agregar el directorio backend al path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

#: Código de salida cuando la configuración solicitada es incompatible.
EXIT_CONFIG_INCOMPATIBLE = 2
#: Código de salida cuando no se puede abrir la base de datos.
EXIT_SIN_BASE = 3


class SchedulerWorkerConflict(RuntimeError):
    """El scheduler embebido es incompatible con los workers efectivos pedidos."""


def _scheduler_is_enabled() -> bool:
    """Consulta la configuración real del scheduler.

    Se lee `settings.scheduler_enabled`, que es el mismo valor que evalúa
    `app.main.lifespan` para arrancar APScheduler. **No** se usa
    `settings.workers`: ese campo no lo consume nadie y no describe el
    arranque real.

    La importación es diferida a propósito, para que importar este módulo (por
    ejemplo desde las pruebas) no requiera cargar la configuración.
    """
    from app.config import settings

    return bool(settings.scheduler_enabled)


def effective_workers(requested_workers: int, reload: bool) -> int:
    """Workers que realmente arrancará Uvicorn.

    Con `reload=True` Uvicorn ejecuta un único proceso de aplicación y descarta
    el número solicitado; por eso el valor efectivo es 1 con independencia de lo
    que se haya pedido en la línea de órdenes.
    """
    if reload:
        return 1
    return requested_workers


def validate_worker_configuration(
    requested_workers: int,
    reload: bool,
    scheduler_enabled: bool,
) -> int:
    """Devuelve los workers efectivos o eleva `SchedulerWorkerConflict`.

    Regla única: el scheduler embebido exige un solo proceso de aplicación.
    """
    efectivos = effective_workers(requested_workers, reload)

    if scheduler_enabled and efectivos > 1:
        raise SchedulerWorkerConflict(
            "CONFIGURACIÓN INCOMPATIBLE: el scheduler está habilitado "
            f"(SCHEDULER_ENABLED=true) y se arrancarían {efectivos} workers efectivos.\n"
            "\n"
            "Cada worker de Uvicorn es un proceso independiente y arrancaría su propio "
            "scheduler, de modo que la sincronización NVD y el reintento de notificaciones "
            f"se ejecutarían {efectivos} veces en paralelo.\n"
            "\n"
            "Elija una de estas dos opciones:\n"
            "  1) Ejecute con un solo worker:  --workers 1\n"
            "  2) Deshabilite el scheduler:    SCHEDULER_ENABLED=false en backend/.env\n"
            "\n"
            "Esta comprobación no es coordinación distribuida: solo impide un arranque "
            "incoherente desde run_server.py."
        )

    return efectivos


def problema_con_la_base() -> str | None:
    """Explica por qué no se puede abrir la base de datos, o None si se puede."""
    from sqlalchemy.exc import OperationalError
    from app.database import engine

    try:
        with engine.connect():
            return None
    except OperationalError as exc:
        url, detalle = engine.url, str(exc.orig).strip()
    if "does not exist" in detalle and f'database "{url.database}"' in detalle:
        solucion = f"Todavía no existe. Créala con:\n  createdb -O {url.username} {url.database}"
    else:
        solucion = "Comprueba que PostgreSQL esté en marcha y que DATABASE_URL, en backend/.env, sea correcta."
    return f"No se puede abrir la base de datos «{url.database}».\n{solucion}\n\nDetalle: {detalle}"


def main(argv=None, scheduler_enabled_resolver=_scheduler_is_enabled):
    parser = argparse.ArgumentParser(
        description='Servidor API - Plataforma de Detección IoT'
    )
    parser.add_argument(
        '--host',
        default='127.0.0.1',
        help='Host para el servidor (default: 127.0.0.1, solo uso local; ver SEGURIDAD.md)'
    )
    parser.add_argument(
        '--port',
        type=int,
        default=8000,
        help='Puerto para el servidor (default: 8000)'
    )
    parser.add_argument(
        '--reload',
        action='store_true',
        help='Habilitar auto-reload en desarrollo'
    )
    parser.add_argument(
        '--workers',
        type=int,
        default=1,
        help='Número de workers (default: 1; >1 requiere SCHEDULER_ENABLED=false)'
    )

    args = parser.parse_args(argv)

    # ── Validación previa al arranque ────────────────────────────────────────
    # Ocurre ANTES de uvicorn.run: si la combinación es incompatible no se
    # arranca nada.
    scheduler_enabled = bool(scheduler_enabled_resolver())
    try:
        workers = validate_worker_configuration(
            requested_workers=args.workers,
            reload=args.reload,
            scheduler_enabled=scheduler_enabled,
        )
    except SchedulerWorkerConflict as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(EXIT_CONFIG_INCOMPATIBLE)

    problema = problema_con_la_base()
    if problema:
        print(problema, file=sys.stderr)
        sys.exit(EXIT_SIN_BASE)

    print("=" * 70)
    print("🚀 Plataforma de Detección de Tráfico Malicioso IoT")
    print("=" * 70)
    print(f"🏠 Panel: http://{args.host}:{args.port}")
    print(f"📚 Documentación: http://{args.host}:{args.port}/docs")
    print(f"🔄 Auto-reload: {'Activado' if args.reload else 'Desactivado'}")
    print(f"👷 Workers solicitados: {args.workers} | efectivos: {workers}")
    print(f"⏱️  Scheduler: {'habilitado' if scheduler_enabled else 'deshabilitado'}")
    print("=" * 70)
    print()

    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=workers,
        log_level="info",
        access_log=True
    )


if __name__ == "__main__":
    main()

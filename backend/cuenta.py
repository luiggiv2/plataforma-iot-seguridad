#!/usr/bin/env python3
"""
Acceso a la plataforma desde el equipo donde está instalada.

    python cuenta.py restablecer     # contraseña olvidada: elige otra
    python cuenta.py clave-captura   # clave nueva para el programa de captura
"""
import argparse
import getpass
import logging
import os
import sys

os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.getcwd())


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("orden", choices=["restablecer", "clave-captura"])
    orden = p.parse_args().orden

    logging.disable(logging.INFO)
    from app.database import SessionLocal, migrar
    from app.models.account import HOGAR
    from app.services import auth_service as auth
    from app.services.historial import anotar

    migrar()
    with SessionLocal() as db:
        if orden == "clave-captura":
            auth.escribir_privado(auth.ARCHIVO_CLAVE_SENSOR, auth.crear_clave_sensor(db))
            anotar(db, "cuenta", "Se creó una clave de captura nueva")
            db.commit()
            print(f"Clave guardada en {auth.ARCHIVO_CLAVE_SENSOR}\n"
                  "El programa de captura la lee sola si está en este equipo. La anterior ya no vale.")
            return 0
        nueva = getpass.getpass(f"Contraseña nueva (mínimo {auth.CONTRASENA_MIN} caracteres): ")
        if not auth.CONTRASENA_MIN <= len(nueva) <= auth.CONTRASENA_MAX:
            print("La contraseña es demasiado corta o demasiado larga.", file=sys.stderr)
            return 1
        if nueva != getpass.getpass("Repítela: "):
            print("No coinciden.", file=sys.stderr)
            return 1
        auth.guardar_contrasena(db, HOGAR, nueva)
        anotar(db, "cuenta", "Se restableció la contraseña del hogar")
        db.commit()
        print("Contraseña cambiada. Se cerraron las sesiones de la cuenta del hogar.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/bin/sh
# Instala o actualiza la plataforma con Docker. Los datos se conservan.
set -eu
cd "$(dirname "$0")"

docker info >/dev/null 2>&1 || { echo "Docker no está en marcha. Ábrelo y vuelve a intentarlo."; exit 1; }

if [ "$(uname)" = Darwin ]; then
    interfaz=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
    ip=$(ipconfig getifaddr "${interfaz:-en0}" || true)
    nombre=$(scutil --get LocalHostName 2>/dev/null || hostname)
else
    ip=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    nombre=$(hostname)
fi
export CASA_DIRECCIONES="${CASA_DIRECCIONES:-$ip}" CASA_NOMBRE="${CASA_NOMBRE:-${nombre%%.*}}"

docker compose up -d --build --wait

echo
echo "La plataforma está en marcha."
echo "  En este equipo:   http://127.0.0.1:${PUERTO_LOCAL:-8000}"
[ -z "$CASA_DIRECCIONES" ] || echo "  Desde el móvil:   https://${CASA_DIRECCIONES%%,*}:8443"
codigo=$(docker compose logs --no-log-prefix plataforma 2>/dev/null | sed -n 's/.*desde otro equipo: //p' | tail -1)
[ -z "$codigo" ] || echo "  Si es la primera vez, el código para elegir la contraseña es:  $codigo"
echo
echo "Parar: docker compose stop    Volver a iniciar o actualizar: ./instalar.sh"

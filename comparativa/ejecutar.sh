#!/bin/sh
# Pasa las mismas capturas por Suricata (reglas ET Open) y Zeek, con su configuración de fábrica.
#   ./ejecutar.sh CARPETA_CAPTURAS CARPETA_SALIDA
# Las capturas se leen en local, en solo lectura y sin red. Necesita Docker y Zeek.
set -eu
capturas=$(cd "$1" && pwd); mkdir -p "$2"; salida=$(cd "$2" && pwd); aqui=$(cd "$(dirname "$0")" && pwd)
imagen=jasonish/suricata:latest
mkdir -p "$salida/reglas" "$salida/zeek"
docker run --rm -v "$salida/reglas":/var/lib/suricata --entrypoint suricata-update $imagen --no-test

# Dos pasadas: la de fábrica (ataques desde fuera de la red) y otra que vigila también los
# internos. -k none: el equipo que captura no calcula las sumas de comprobación.
for pasada in fabrica interno; do
    extra=""; [ $pasada = fabrica ] || extra="--set vars.address-groups.EXTERNAL_NET=any"
    for f in "$capturas"/*.pcap*; do
        n=$(basename "${f%.*}"); mkdir -p "$salida/$pasada/$n"
        docker run --rm --network none -v "$capturas":/pcap:ro -v "$salida/reglas":/var/lib/suricata:ro \
            -v "$salida/$pasada/$n":/out --entrypoint suricata $imagen -k none $extra \
            --set outputs.1.eve-log.enabled=no -S /var/lib/suricata/rules/suricata.rules \
            -l /out -r "/pcap/$(basename "$f")" >/dev/null
    done
done

# local.zeek es el de fábrica sin «detect-MHR», que consulta por internet las huellas de los archivos.
for f in "$capturas"/*.pcap*; do
    n=$(basename "${f%.*}"); mkdir -p "$salida/zeek/$n"
    (cd "$salida/zeek/$n" && ZEEK_DNS_FAKE=1 zeek -C -r "$f" "$aqui/local.zeek" >/dev/null 2>&1)
done

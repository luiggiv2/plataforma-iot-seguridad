#!/bin/bash
# =============================================================================
# gotham_capture.sh — Captura de tráfico en vivo con rotación automática
#
# Uso:
#   chmod +x gotham_capture.sh
#   sudo ./gotham_capture.sh [interfaz] [segundos_rotacion]
#
# Ejemplos:
#   sudo ./gotham_capture.sh eth0 30
#   sudo ./gotham_capture.sh ens33 60
#
# Requisitos (Ubuntu):
#   sudo apt-get install tcpdump
# =============================================================================

IFACE="${1:-eth0}"
ROTATION="${2:-30}"
CAPTURE_DIR="./captures"
LOG_FILE="./gotham_capture.log"

mkdir -p "$CAPTURE_DIR"

echo "[$(date)] Iniciando captura en interfaz $IFACE, rotación cada ${ROTATION}s" | tee -a "$LOG_FILE"
echo "[$(date)] Archivos en: $CAPTURE_DIR" | tee -a "$LOG_FILE"
echo "[$(date)] Presiona Ctrl+C para detener" | tee -a "$LOG_FILE"
echo "---" | tee -a "$LOG_FILE"

# -G: rotar cada N segundos
# -w: nombre con timestamp
# -z: ejecutar script al cerrar cada archivo (opcional, usamos watcher en su lugar)
# -i: interfaz
# Se captura todo el tráfico IP (filtro opcional: 'tcp or udp')
sudo tcpdump \
    -i "$IFACE" \
    -G "$ROTATION" \
    -w "${CAPTURE_DIR}/gotham_%Y%m%d_%H%M%S.pcap" \
    -s 0 \
    2>>"$LOG_FILE"

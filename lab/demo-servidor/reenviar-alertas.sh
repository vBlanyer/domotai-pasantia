#!/bin/bash
# Reenvío de alertas del Wazuh del laboratorio al MDR del servidor del cliente, por TCP (una alerta JSON
# por línea), como lo haría el SIEM de un cliente con el MDR en otra máquina. Se copia y se ejecuta DENTRO
# del contenedor de Wazuh (tiene bash y python3, no nc). Si el MDR se reinicia, reintenta y no pierde la
# línea en curso.
#
#   reenviar-alertas.sh <ip-del-mdr> <puerto>
set -u
DESTINO="${1:?ip del MDR}"
PUERTO="${2:?puerto}"
tail -n0 -F /var/ossec/logs/alerts/alerts.json | python3 -u -c '
import socket, sys, time
destino, puerto = sys.argv[1], int(sys.argv[2])
s = None
for linea in sys.stdin.buffer:
    while True:
        try:
            if s is None:
                s = socket.create_connection((destino, puerto), timeout=5)
            s.sendall(linea)
            break
        except OSError:
            if s is not None:
                s.close()
            s = None
            time.sleep(1)
' "$DESTINO" "$PUERTO"

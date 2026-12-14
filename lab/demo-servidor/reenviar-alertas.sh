#!/bin/bash
# Reenvío de alertas del Wazuh del laboratorio al MDR del servidor del cliente, por TCP (una alerta JSON
# por línea), como lo haría el SIEM de un cliente con el MDR en otra máquina. Se copia y se ejecuta DENTRO
# del contenedor de Wazuh (tiene bash y python3, no nc). Si el MDR cierra la conexión (se reinicia, o la
# corta tras 15 min sin datos), reconecta antes de enviar y no pierde la línea en curso.
#
#   reenviar-alertas.sh <ip-del-mdr> <puerto>
set -u
DESTINO="${1:?ip del MDR}"
PUERTO="${2:?puerto}"
tail -n0 -F /var/ossec/logs/alerts/alerts.json | python3 -u -c '
import select, socket, sys, time
destino, puerto = sys.argv[1], int(sys.argv[2])
s = None
for linea in sys.stdin.buffer:
    while True:
        try:
            # el MDR nunca escribe: si el socket está legible es que cerró (inactividad o reinicio), y el
            # sendall a un socket cerrado por el otro lado «funciona» y la línea se pierde
            if s is not None and select.select([s], [], [], 0)[0] and not s.recv(1, socket.MSG_PEEK):
                raise OSError("el MDR cerró la conexión")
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

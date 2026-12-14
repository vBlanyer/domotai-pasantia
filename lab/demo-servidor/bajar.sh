#!/bin/sh
# Quita el servidor del cliente de la demo. No toca el banco ni run/demo-servidor (token y clave del
# analista), para que un `levantar.sh` posterior no tenga que darlos de nuevo.
#
#   sh lab/demo-servidor/bajar.sh
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SRV=srv-mdr
IP_SRV=172.20.20.50
GESTION=clab-banco-mdr-siem

WAZUH=clab-red-cliente-wazuh
# el reenvío de alertas dentro de Wazuh (su tail incluido)
docker exec "$WAZUH" sh -c 'for p in $(ps -eo pid,args | grep -E "reenviar-alertas|python3 -u -c" | grep -v grep | awk "{print \$1}"); do kill $p; done
  for p in $(ps -eo pid,args | grep "tail -n0 -F /var/ossec/logs/alerts/alerts.json" | grep -v grep | awk "{print \$1}"); do kill $p; done' 2>/dev/null \
  && echo "== reenvío de alertas parado" || true
docker rm -f "$SRV" >/dev/null 2>&1 && echo "== $SRV quitado" || echo "== $SRV no estaba"
docker exec "$GESTION" iptables -t nat -D POSTROUTING -s "$IP_SRV" -o eth1 -j MASQUERADE 2>/dev/null \
  && echo "== NAT quitado de mdr-siem" || true

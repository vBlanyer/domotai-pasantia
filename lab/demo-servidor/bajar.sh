#!/bin/sh
# Quita el servidor del cliente de la demo. No toca el banco ni run/demo-servidor (token y clave del
# analista), para que un `levantar.sh` posterior no tenga que darlos de nuevo.
#
#   sh lab/demo-servidor/bajar.sh
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SRV=srv-mdr
IP_SRV=172.20.20.50
GESTION=clab-banco-mdr-siem

docker rm -f "$SRV" >/dev/null 2>&1 && echo "== $SRV quitado" || echo "== $SRV no estaba"
docker exec "$GESTION" iptables -t nat -D POSTROUTING -s "$IP_SRV" -o eth1 -j MASQUERADE 2>/dev/null \
  && echo "== NAT quitado de mdr-siem" || true

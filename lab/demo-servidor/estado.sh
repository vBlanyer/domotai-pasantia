#!/bin/sh
# ¿Está lista la demo del servidor del cliente? Una línea `ok …` por comprobación, o `FALLO …` con lo
# que hay que hacer. Termina con 0 si todo está bien y con 1 si algo falla.
#
#   sh lab/demo-servidor/estado.sh
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SRV=srv-mdr
RUN="$RAIZ/run/demo-servidor"
FALLOS=0

ok() { echo "ok     $*"; }
fallo() { echo "FALLO  $*"; FALLOS=1; }
en_srv() { docker exec "$SRV" sh -c "$1"; }

if [ "$(docker inspect -f '{{.State.Running}}' "$SRV" 2>/dev/null)" != "true" ]; then
  fallo "$SRV no está en marcha: sh lab/demo-servidor/levantar.sh"
  exit 1
fi
ok "$SRV en marcha"

sistema=$(en_srv 'systemctl is-system-running 2>/dev/null')
case "$sistema" in
  running|degraded) ok "systemd en marcha ($sistema)" ;;
  *) fallo "systemd no está listo en $SRV ($sistema)" ;;
esac

for ip in 10.10.0.10 10.0.0.254; do
  if en_srv "ssh-keyscan -T 5 -t rsa $ip 2>/dev/null | grep -q '^$ip '"; then
    ok "$SRV llega por SSH a $ip"
  else
    fallo "$SRV no llega por SSH a $ip (ruta o NAT en mdr-siem): sh lab/demo-servidor/levantar.sh"
  fi
done

exit $FALLOS

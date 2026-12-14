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

if en_srv 'test -f /opt/mdr/VERSION'; then
  ok "MDR instalado en /opt/mdr ($(en_srv 'cat /opt/mdr/VERSION'))"
else
  fallo "/opt/mdr no está instalado: sh lab/demo-servidor/levantar.sh"
fi
if [ "$(en_srv 'systemctl is-active mdr-triaje 2>/dev/null')" = "active" ]; then
  ok "servicio mdr-triaje activo"
else
  fallo "el servicio mdr-triaje no está activo: docker exec $SRV journalctl -u mdr-triaje -n 30"
fi
if en_srv 'mdr estado >/dev/null 2>&1'; then
  ok "mdr estado: todo correcto"
else
  fallo "mdr estado avisa de algo: docker exec $SRV mdr estado"
fi
if [ -s "$RUN/token" ]; then
  ok "token de la consola en run/demo-servidor/token"
else
  fallo "sin token: docker exec $SRV mdr analista baja blanyer && sh lab/demo-servidor/levantar.sh"
fi
# Contención: la clave del conector entra y el envoltorio deja ejecutar un comando del catálogo
SSH_CONECTOR="ssh -n -i /var/lib/mdr/conector/clave -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/var/lib/mdr/conector/known_hosts -o ConnectTimeout=5"
for par in fw-edge:10.0.0.254 core-db:10.50.0.10; do
  n=${par%%:*}; ip=${par##*:}
  if en_srv "sudo -u triaje $SSH_CONECTOR triaje@$ip 'sudo -n /usr/local/sbin/mdr-accion iptables -L -n || sudo -n /usr/local/sbin/mdr-accion ss -tunap' >/dev/null 2>&1"; then
    ok "el conector contiene en $n ($ip)"
  else
    fallo "el conector no puede actuar en $n ($ip): sh lab/demo-servidor/levantar.sh"
  fi
done

exit $FALLOS

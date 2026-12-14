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

# La ruta a la red del banco pasa por mdr-siem (su IP en clab cambia al recrear el banco) y sale con su NAT,
# para que los equipos vean la IP de gestión del MDR y no 172.20.20.50
IP_GESTION=$(docker inspect -f '{{(index .NetworkSettings.Networks "clab").IPAddress}}' clab-banco-mdr-siem 2>/dev/null)
if [ -n "$IP_GESTION" ] && en_srv 'ip route get 10.10.0.10' | grep -q "via $IP_GESTION "; then
  ok "la ruta a la red del banco pasa por mdr-siem ($IP_GESTION)"
else
  fallo "la ruta a la red del banco no pasa por mdr-siem (${IP_GESTION:-sin IP}): sh lab/demo-servidor/levantar.sh"
fi
if docker exec clab-banco-mdr-siem iptables -t nat -C POSTROUTING -s "$(docker inspect -f '{{(index .NetworkSettings.Networks "clab").IPAddress}}' "$SRV")" -o eth1 -j MASQUERADE 2>/dev/null; then
  ok "mdr-siem enmascara al servidor (los equipos ven la IP de gestión)"
else
  fallo "mdr-siem no enmascara al servidor: sh lab/demo-servidor/levantar.sh"
fi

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
# Los equipos aceptan la clave del conector: recrear el banco borra el aprovisionamiento, y la última prueba
# de Conectividad (abajo) seguiría diciendo «verificada»
PUB=$(en_srv 'cat /var/lib/mdr/conector/clave.pub 2>/dev/null')
for n in fw-edge core-db middleware; do
  if [ -n "$PUB" ] && docker exec "clab-banco-$n" sh -c "test -x /usr/local/sbin/mdr-accion &&
       grep -qxF '$PUB' \"\$(getent passwd triaje | cut -d: -f6)/.ssh/authorized_keys\"" 2>/dev/null; then
    ok "$n acepta la clave del conector de $SRV"
  else
    fallo "$n no tiene la clave del conector de $SRV (¿banco recreado?): sh lab/demo-servidor/levantar.sh"
  fi
done
# Contención: la última prueba de Conectividad del propio MDR (sin abrir conexiones: una comprobación por
# SSH desde aquí aparecería en la consola como actividad desconocida)
if [ -s "$RUN/token" ]; then
  conect=$(en_srv "curl -s -H 'Authorization: Bearer $(cat "$RUN/token")' http://127.0.0.1:8787/api/conectividad" 2>/dev/null)
  for n in fw-edge core-db middleware; do
    if printf "%s" "$conect" | python3 -c "import json,sys;d=json.load(sys.stdin);e=next(e for e in d['equipos'] if e['nombre']=='$n');sys.exit(0 if (e.get('ultima_prueba') or {}).get('estado')=='verificada' else 1)" 2>/dev/null; then
      ok "el conector contiene en $n (verificado en Conectividad)"
    else
      fallo "el conector no está verificado en $n: sh lab/demo-servidor/levantar.sh"
    fi
  done
fi

if linea=$(sh "$RAIZ/lab/demo-servidor/modelo.sh" 2>&1); then
  ok "modelo de lenguaje: $linea"
else
  fallo "modelo de lenguaje: $linea"
fi

if docker exec clab-red-cliente-wazuh sh -c 'ps -eo args | grep -v grep | grep -q reenviar-alertas'; then
  ok "Wazuh reenvía las alertas a $SRV"
else
  fallo "el reenvío de alertas no está en marcha: sh lab/demo-servidor/levantar.sh"
fi

exit $FALLOS

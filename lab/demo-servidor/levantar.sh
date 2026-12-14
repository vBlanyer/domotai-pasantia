#!/bin/sh
# Prepara la demo del servidor del cliente: un servidor Ubuntu 24.04 con systemd (srv-mdr) en la red de
# gestión del laboratorio, con el MDR instalado como en producción, y el banco como red del cliente.
# Idempotente: se repite sin romper nada (también tras `banco.sh down/up`).
#
#   sh lab/demo-servidor/levantar.sh
#
# Requiere el banco levantado (sh lab/banco/banco.sh up). Después: sh lab/demo-servidor/estado.sh
set -eu
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
AQUI="$RAIZ/lab/demo-servidor"
SRV=srv-mdr
IP_SRV=172.20.20.50
IMAGEN=demo-srv-mdr
RUN="$RAIZ/run/demo-servidor"
WAZUH=clab-red-cliente-wazuh
GESTION=clab-banco-mdr-siem
IP_GESTION=172.20.20.10

paso() { echo "== $*"; }
die() { echo "levantar: $*" >&2; exit 1; }
en_srv() { docker exec "$SRV" sh -c "$1"; }

mkdir -p "$RUN"
chmod 700 "$RUN"
[ "$(docker inspect -f '{{.State.Running}}' "$GESTION" 2>/dev/null)" = "true" ] \
  || die "el banco no está levantado: sh lab/banco/banco.sh up"

# --- 1. La imagen del servidor (se reconstruye solo si cambia el Dockerfile) ---
huella=$(sha256sum "$AQUI/Dockerfile" | cut -c1-12)
if [ "$(docker image inspect -f '{{index .Config.Labels "huella"}}' "$IMAGEN" 2>/dev/null)" != "$huella" ]; then
  paso "construyendo la imagen del servidor ($IMAGEN)"
  docker build -q --label huella="$huella" -t "$IMAGEN" "$AQUI" >/dev/null
fi

# --- 2. El servidor ---
if [ "$(docker inspect -f '{{.State.Running}}' "$SRV" 2>/dev/null)" != "true" ]; then
  docker rm -f "$SRV" >/dev/null 2>&1 || true
  paso "arrancando $SRV ($IP_SRV)"
  docker run -d --name "$SRV" --hostname "$SRV" --network clab --ip "$IP_SRV" \
    --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock "$IMAGEN" >/dev/null
fi
i=0
until en_srv 'systemctl is-system-running 2>/dev/null' | grep -qE 'running|degraded'; do
  i=$((i + 1)); [ "$i" -le 60 ] || die "systemd no arrancó en $SRV"
  sleep 1
done

# --- 3. Red: el servidor llega a las redes del banco por su nodo de gestión, con NAT, para que los equipos
#        lo vean como 10.100.0.10 (la ip_gestion del perfil, un origen legítimo) ---
for red in 10.0.0.0/8 198.51.100.0/24; do
  en_srv "ip route replace $red via $IP_GESTION"
done
docker exec "$GESTION" sh -c "sysctl -qw net.ipv4.ip_forward=1
  iptables -t nat -C POSTROUTING -s $IP_SRV -o eth1 -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s $IP_SRV -o eth1 -j MASQUERADE"
paso "$SRV listo en la red del laboratorio"

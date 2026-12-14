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

paso() { echo "== $*"; }
die() { echo "levantar: $*" >&2; exit 1; }
en_srv() { docker exec "$SRV" sh -c "$1"; }

mkdir -p "$RUN"
chmod 700 "$RUN"
[ "$(docker inspect -f '{{.State.Running}}' "$GESTION" 2>/dev/null)" = "true" ] \
  || die "el banco no está levantado: sh lab/banco/banco.sh up"
# la IP de mdr-siem en clab la reparte Docker y cambia al recrear el banco (la .10 puede ser otro nodo)
IP_GESTION=$(docker inspect -f '{{(index .NetworkSettings.Networks "clab").IPAddress}}' "$GESTION")
[ -n "$IP_GESTION" ] || die "mdr-siem no tiene IP en la red clab"

# --- 1. La imagen del servidor (se reconstruye solo si cambia el Dockerfile) ---
huella=$(sha256sum "$AQUI/Dockerfile" | cut -c1-12)
if [ "$(docker image inspect -f '{{index .Config.Labels "huella"}}' "$IMAGEN" 2>/dev/null)" != "$huella" ]; then
  paso "construyendo la imagen del servidor ($IMAGEN)"
  docker build -q --label huella="$huella" -t "$IMAGEN" "$AQUI" >/dev/null
fi

# --- 2. El servidor ---
# se recrea si no está en marcha o si es de una imagen anterior (cambió el Dockerfile)
if [ "$(docker inspect -f '{{.State.Running}}' "$SRV" 2>/dev/null)" != "true" ] \
   || [ "$(docker inspect -f '{{.Image}}' "$SRV" 2>/dev/null)" != "$(docker image inspect -f '{{.Id}}' "$IMAGEN")" ]; then
  docker rm -f "$SRV" >/dev/null 2>&1 || true
  # un servidor nuevo trae claves de host nuevas: el túnel del analista olvida las del anterior
  [ -f "$RUN/known_hosts" ] && ssh-keygen -q -R "$IP_SRV" -f "$RUN/known_hosts" >/dev/null 2>&1 || true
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

# La zona horaria del servidor, la de este equipo (un servidor del cliente va en la hora local del cliente)
ZONA=$(readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||')
ZONA_CAMBIADA=0
if [ -n "$ZONA" ] && [ "$(en_srv 'readlink /etc/localtime' | sed 's|.*/zoneinfo/||')" != "$ZONA" ]; then
  en_srv "ln -sf /usr/share/zoneinfo/$ZONA /etc/localtime && echo $ZONA > /etc/timezone"
  ZONA_CAMBIADA=1
fi

# --- 3. Red: el servidor llega a las redes del banco por su nodo de gestión, con NAT, para que los equipos
#        lo vean como 10.100.0.10 (la ip_gestion del perfil, un origen legítimo) ---
for red in 10.0.0.0/8 198.51.100.0/24; do
  en_srv "ip route replace $red via $IP_GESTION"
done
docker exec "$GESTION" sh -c "sysctl -qw net.ipv4.ip_forward=1
  iptables -t nat -C POSTROUTING -s $IP_SRV -o eth1 -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s $IP_SRV -o eth1 -j MASQUERADE"
paso "$SRV listo en la red del laboratorio"

# --- 4. El paquete del MDR (el de producción, desde el último commit; no se publica) ---
# la versión del último commit que cambia lo que lleva el paquete (los commits del laboratorio no reinstalan)
ULTIMO=$(git -C "$RAIZ" log -1 --format=%h -- backend/mdr bin deploy frontend)
VERSION=$(git -C "$RAIZ" describe --tags --always "$ULTIMO" | sed "s/^v//")
PAQUETE="$RAIZ/dist/mdr-$VERSION.tar.gz"
if [ ! -f "$PAQUETE" ]; then
  paso "generando el paquete mdr-$VERSION"
  (cd "$RAIZ" && sh deploy/empaquetar.sh "$VERSION" >/dev/null)
fi
CAMBIO=$ZONA_CAMBIADA
if [ "$(en_srv 'cat /opt/mdr/VERSION 2>/dev/null' || true)" != "$VERSION" ]; then
  paso "instalando mdr-$VERSION en $SRV con instalar.sh"
  docker cp "$PAQUETE" "$SRV:/root/"
  en_srv "cd /root && tar -xzf mdr-$VERSION.tar.gz && cd mdr-$VERSION && ./instalar.sh" | sed 's/^/   /'
  # (sin pipefail en sh: el resultado se comprueba por lo que deja instalado)
  [ "$(en_srv 'cat /opt/mdr/VERSION 2>/dev/null' || true)" = "$VERSION" ] || die "instalar.sh no dejó mdr-$VERSION en /opt/mdr"
  CAMBIO=1
fi

# --- 5. El perfil y la postura del cliente (la red del banco y su último escaneo) ---
# (sin los comentarios que remiten al repositorio del laboratorio: el cliente no lo tiene)
sed '/^[[:space:]]*#.*lab\//d' "$RAIZ/backend/mdr/perfiles/bancario.yml" > "$RUN/perfil.yml"
docker cp "$RUN/perfil.yml" "$SRV:/etc/mdr/perfil.yml"
docker cp "$RAIZ/lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json" "$SRV:/var/lib/mdr/postura.json"
en_srv 'chown root:triaje /etc/mdr/perfil.yml && chmod 0640 /etc/mdr/perfil.yml
  chown triaje:triaje /var/lib/mdr/postura.json && chmod 0600 /var/lib/mdr/postura.json'

# --- 6. mdr configurar: alertas por la red, permitidas solo desde Wazuh ---
IP_WAZUH=$(docker inspect -f '{{(index .NetworkSettings.Networks "clab").IPAddress}}' "$WAZUH")
[ -n "$IP_WAZUH" ] || die "no encuentro la IP de Wazuh ($WAZUH)"
if ! en_srv "grep -qx 'TRIAJE_PERMITIR=$IP_WAZUH' /etc/mdr/triaje.env 2>/dev/null"; then
  paso "mdr configurar (alertas por la red desde $IP_WAZUH)"
  # perfil [Enter] · alertas por la red [2] · puerto [Enter = 6514] · IP del SIEM · sin TLS · sin bases DB-IP
  printf '\n2\n\n%s\n\n\n\n' "$IP_WAZUH" | docker exec -i "$SRV" mdr configurar | sed 's/^/   /'
  en_srv "grep -qx 'TRIAJE_PERMITIR=$IP_WAZUH' /etc/mdr/triaje.env 2>/dev/null" \
    || die "mdr configurar no dejó TRIAJE_PERMITIR=$IP_WAZUH en /etc/mdr/triaje.env: docker exec -it $SRV mdr configurar"
  CAMBIO=1
fi

# --- 7. El conector: su clave en el servidor, dada de alta en los equipos junto a la del laboratorio ---
NODOS="web-banking api-movil swift-alliance middleware core-db hsm atm taquilla fw-core fw-edge"
for n in $NODOS; do
  if ! docker exec "clab-banco-$n" test -x /usr/local/sbin/mdr-accion 2>/dev/null; then
    paso "el banco no está aprovisionado ($n): banco.sh aprovisionar"
    sh "$RAIZ/lab/banco/banco.sh" aprovisionar >/dev/null
    break
  fi
done
en_srv 'install -d -o triaje -g triaje -m 700 /var/lib/mdr/conector
  [ -f /var/lib/mdr/conector/clave ] || sudo -u triaje ssh-keygen -q -t ed25519 -N "" -C mdr-conector -f /var/lib/mdr/conector/clave'
PUB=$(en_srv 'cat /var/lib/mdr/conector/clave.pub')
for n in $NODOS; do
  docker exec "clab-banco-$n" sh -c "f=\$(getent passwd triaje | cut -d: -f6)/.ssh/authorized_keys
    grep -qxF '$PUB' \"\$f\" || echo '$PUB' >> \"\$f\""
done
IPS="$(cd "$RAIZ" && python3 -m lab.banco.red nodos | tr ' ' '\n' | cut -d: -f2) 10.0.0.1 10.100.0.1 10.0.0.254"
en_srv ": > /tmp/kh; for ip in $(echo $IPS); do ssh-keyscan -T 5 \$ip 2>/dev/null >> /tmp/kh; done
  install -o triaje -g triaje -m 600 /tmp/kh /var/lib/mdr/conector/known_hosts && rm -f /tmp/kh"

# --- 8. El analista: cuenta SSH limitada al túnel y token de la consola ---
[ -f "$RUN/analista" ] || ssh-keygen -q -t ed25519 -N "" -C blanyer-demo -f "$RUN/analista"
if ! en_srv 'mdr analista lista' | grep -qx blanyer; then
  paso "mdr analista alta blanyer"
  docker cp "$RUN/analista.pub" "$SRV:/root/blanyer.pub"
  salida=$(en_srv 'mdr analista alta blanyer --clave-ssh /root/blanyer.pub')
  echo "$salida" | grep -E '^  [0-9a-f]{40,}$' | tr -d ' ' > "$RUN/token"
  chmod 600 "$RUN/token"
  [ -s "$RUN/token" ] || die "no se pudo leer el token de la salida de mdr analista"
fi

# --- 9. Bases de países y organizaciones: las de muestra del laboratorio, en el formato de DB-IP Lite ---
if ! en_srv 'test -f /var/lib/mdr/dbip-country-lite.csv.gz && test -f /var/lib/mdr/dbip-asn-lite.csv.gz'; then
  paso "mdr instalar-geoip / instalar-asn (bases de muestra)"
  gzip -c "$RAIZ/lab/geo_demo/geoip-muestra.csv" > "$RUN/dbip-country-lite.csv.gz"
  gzip -c "$RAIZ/lab/geo_demo/asn-muestra.csv" > "$RUN/dbip-asn-lite.csv.gz"
  docker cp "$RUN/dbip-country-lite.csv.gz" "$SRV:/root/"
  docker cp "$RUN/dbip-asn-lite.csv.gz" "$SRV:/root/"
  en_srv 'mdr instalar-geoip /root/dbip-country-lite.csv.gz && mdr instalar-asn /root/dbip-asn-lite.csv.gz' | sed 's/^/   /'
  CAMBIO=1
fi

[ "$CAMBIO" = 0 ] || en_srv 'systemctl restart mdr-triaje'
i=0
until en_srv 'curl -sf http://127.0.0.1:8787/healthz >/dev/null'; do
  i=$((i + 1)); [ "$i" -le 30 ] || die "la consola no responde: docker exec $SRV journalctl -u mdr-triaje -n 30"
  sleep 1
done

# --- 10. Conectividad: el MDR prueba cada equipo no protegido (lo que haría el analista en la consola) ---
TOKEN=$(cat "$RUN/token")
EQUIPOS=$(en_srv "curl -s -H 'Authorization: Bearer $TOKEN' http://127.0.0.1:8787/api/conectividad" \
  | python3 -c "import json,sys;print(' '.join(e['nombre'] for e in json.load(sys.stdin)['equipos'] if not e.get('protegido')))")
for e in $EQUIPOS; do
  r=$(en_srv "curl -s -X POST -H 'Authorization: Bearer $TOKEN' -H 'Content-Type: application/json' \\
        -d '{\"equipo\":\"$e\"}' http://127.0.0.1:8787/api/conectividad/probar")
  case "$r" in
    *'"estado": "verificada"'*|*'reintentar_en'*) ;;
    *) echo "   aviso: $e no queda verificado: $(echo "$r" | cut -c1-160)" ;;
  esac
done
paso "MDR instalado y configurado en $SRV"

# --- 11. Wazuh envía las alertas al servidor por la red (como el SIEM de un cliente) ---
if ! docker exec "$WAZUH" sh -c 'ps -eo args | grep -v grep | grep -q reenviar-alertas'; then
  docker cp "$AQUI/reenviar-alertas.sh" "$WAZUH:/usr/local/bin/reenviar-alertas.sh"
  docker exec "$WAZUH" chmod 755 /usr/local/bin/reenviar-alertas.sh
  docker exec -d "$WAZUH" /usr/local/bin/reenviar-alertas.sh "$IP_SRV" 6514
  paso "Wazuh reenvía las alertas a $SRV:6514"
fi

# --- 12. El túnel del analista (como en producción: la consola solo escucha en 127.0.0.1 del servidor) ---
TUNEL="ssh -i $RUN/analista -o UserKnownHostsFile=$RUN/known_hosts -o StrictHostKeyChecking=accept-new -N -L 8787:127.0.0.1:8787 blanyer@$IP_SRV"
if ss -ltn 2>/dev/null | grep -q '127.0.0.1:8787 ' && ! pgrep -f "8787:127.0.0.1:8787 blanyer@$IP_SRV" >/dev/null; then
  echo "AVISO: el puerto 8787 de este equipo ya está ocupado por otro programa (¿el daemon del laboratorio?)."
  echo "       Páralo antes de abrir el túnel, o el navegador enseñará otra consola."
fi
cat <<FIN

Listo. Para entrar en la consola del servidor del cliente:
  1. Abre el túnel (en otra terminal; Ctrl+C lo cierra):
       $TUNEL
  2. Navegador: http://127.0.0.1:8787   token: $RUN/token
  Estado: sh lab/demo-servidor/estado.sh   ·   en el servidor: docker exec -it $SRV bash
FIN

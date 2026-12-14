#!/bin/sh
# El modelo de lenguaje del MDR del servidor del cliente: el gateway Pepo de la empresa, uno local en
# este equipo, o ninguno (determinista, el de producción por defecto). Lo cambia como lo haría el
# administrador (manual de producción, anexo A): las variables LLM_* en /etc/mdr/triaje.env y reiniciar
# mdr-triaje. La decisión no cambia con el modelo: redacta la justificación (con el RAG) y habilita el
# Asistente IA de la consola.
#
#   sh lab/demo-servidor/modelo.sh                # cuál está puesto y si responde (sale con 1 si no)
#   sh lab/demo-servidor/modelo.sh pepo           # el gateway Pepo, con las credenciales de .env.pepo
#   sh lab/demo-servidor/modelo.sh local [gguf]   # llama-server en este equipo (por defecto, el 1B)
#   sh lab/demo-servidor/modelo.sh ninguno        # sin modelo
#
# Los dos modos con modelo usan el embedder del RAG (bge-m3) en este equipo, en el puente de Docker.
# Si el servidor se recrea (bajar.sh, o levantar.sh tras cambiar su imagen), hay que volver a elegirlo.
set -eu
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SRV=srv-mdr
ENV=/etc/mdr/triaje.env
VARS="TRIAJE_CON_LLM LLM_BASE_URL LLM_API_KEY LLM_MODELO LLM_TLS_INSEGURO LLM_TLS_CA LLAMA_ROL LLM_SLOTS LLAMA_EMBED_URL"

die() { echo "modelo: $*" >&2; exit 1; }
paso() { echo "== $*"; }
en_srv() { docker exec "$SRV" sh -c "$1"; }

[ "$(docker inspect -f '{{.State.Running}}' "$SRV" 2>/dev/null)" = "true" ] \
  || die "$SRV no está en marcha: sh lab/demo-servidor/levantar.sh"
# este equipo visto desde el servidor: el puente de la red clab
PUENTE=$(docker network inspect clab -f '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' \
  | grep -m1 -E '^[0-9]+(\.[0-9]+){3}$') || die "no encuentro el puente IPv4 de la red clab"

# Una línea con el modelo puesto; sale con 1 si está puesto y no responde desde el servidor.
# (Las comprobaciones corren dentro del servidor, con su triaje.env: la clave no pasa por aquí.)
estado() {
  en_srv 'set -a; . /etc/mdr/triaje.env; set +a
    if [ "${TRIAJE_CON_LLM:-}" != 1 ]; then echo "ninguno (determinista: justificación de plantilla)"; exit 0; fi
    u=${LLM_BASE_URL%/}; e=${LLAMA_EMBED_URL%/}
    if [ -n "${LLM_API_KEY:-}" ]; then
      case $u in */v1) m=$u/models ;; *) m=$u/v1/models ;; esac
      c=$(curl -sk -m 8 -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $LLM_API_KEY" "$m")
      que="pepo: ${LLM_MODELO:-?} @ $u"
    else
      c=$(curl -s -m 5 -o /dev/null -w "%{http_code}" "$u/health"); que="local @ $u"
    fi
    ce=$(curl -s -m 5 -o /dev/null -w "%{http_code}" "$e/health")
    if [ "$c" = 200 ] && [ "$ce" = 200 ]; then echo "$que (responde; embedder del RAG también)"; exit 0; fi
    echo "$que — el modelo responde $c y el embedder $ce desde el servidor: sh lab/demo-servidor/modelo.sh <pepo|local>"
    exit 1'
}

# Sustituye las variables del modelo en triaje.env por las líneas que llegan por la entrada estándar
fijar() {
  patron=$(echo "$VARS" | tr ' ' '|')
  docker exec -i "$SRV" sh -c "{ grep -vE '^($patron)=' $ENV || true; cat; } > $ENV.nuevo
    chmod 600 $ENV.nuevo && mv $ENV.nuevo $ENV"
}

reiniciar() {
  paso "reiniciando mdr-triaje"
  en_srv 'systemctl restart mdr-triaje'
  i=0
  until en_srv 'curl -sf -o /dev/null http://127.0.0.1:8787/healthz' 2>/dev/null; do
    i=$((i + 1)); [ "$i" -lt 60 ] || die "mdr-triaje no responde tras el reinicio: docker exec $SRV journalctl -u mdr-triaje -n 30"
    sleep 1
  done
  # lo que dice el propio MDR al arrancar (Consola): «justificador LLM+RAG» o «plantilla», y sus avisos
  token=$(cat "$RAIZ/run/demo-servidor/token" 2>/dev/null || true)
  [ -z "$token" ] || en_srv "curl -s -H 'Authorization: Bearer $token' http://127.0.0.1:8787/api/consola" \
    | python3 -c 'import json,sys; [print("   " + l["linea"]) for l in json.load(sys.stdin)["lineas"] if "justificador" in l["linea"] or "modelo" in l["linea"]]' || true
}

embedder() {
  paso "embedder del RAG en $PUENTE:8082"
  LLAMA_HOST=$PUENTE sh "$RAIZ/lab/scripts/llm-server.sh" --embedder | sed 's/^/   /'
  en_srv "curl -sf -o /dev/null -m 5 http://$PUENTE:8082/health" \
    || die "el servidor no llega al embedder en $PUENTE:8082 (¿hay otro escuchando solo en 127.0.0.1? sh lab/scripts/llm-server.sh --parar-embedder y repite)"
}

case "${1:-}" in
  "")
    estado ;;
  pepo)
    [ -f "$RAIZ/.env.pepo" ] || die "falta .env.pepo (copia .env.pepo.example y pon LLM_BASE_URL y LLM_API_KEY)"
    set -a; . "$RAIZ/.env.pepo"; set +a
    case "${LLM_BASE_URL:-}:${LLM_API_KEY:-}" in
      *TU_SERVIDOR_PEPO*|*TU_API_KEY*|:*|*:) die "rellena LLM_BASE_URL y LLM_API_KEY reales en .env.pepo" ;;
    esac
    # la IP del gateway puede caer en 10.0.0.0/8, que va al banco: ruta propia por este equipo (y su VPN)
    host=$(echo "$LLM_BASE_URL" | sed -E 's|^[a-z]+://||; s|[/:].*||')
    if echo "$host" | grep -qE '^[0-9]+(\.[0-9]+){3}$'; then
      en_srv "ip route replace $host/32 via $PUENTE"
    fi
    embedder
    paso "Pepo: ${LLM_MODELO:-soresu-llm} @ $LLM_BASE_URL"
    {
      echo "TRIAJE_CON_LLM=1"
      echo "LLM_BASE_URL=$LLM_BASE_URL"
      echo "LLM_API_KEY=$LLM_API_KEY"
      [ -z "${LLM_MODELO:-}" ] || echo "LLM_MODELO=$LLM_MODELO"
      [ -z "${LLM_TLS_INSEGURO:-}" ] || echo "LLM_TLS_INSEGURO=$LLM_TLS_INSEGURO"
      [ -z "${LLM_TLS_CA:-}" ] || echo "LLM_TLS_CA=$LLM_TLS_CA"
      [ -z "${LLAMA_ROL:-}" ] || echo "LLAMA_ROL=$LLAMA_ROL"
      [ -z "${LLM_SLOTS:-}" ] || echo "LLM_SLOTS=$LLM_SLOTS"
      echo "LLAMA_EMBED_URL=http://$PUENTE:8082"
    } | fijar
    reiniciar
    estado ;;
  local)
    embedder
    paso "modelo local en $PUENTE:8080 (sin GPU: cada alerta tarda bastante más)"
    LLAMA_HOST=$PUENTE sh "$RAIZ/lab/scripts/llm-server.sh" ${2:+"$2"} | sed 's/^/   /'
    en_srv "curl -sf -o /dev/null -m 5 http://$PUENTE:8080/health" \
      || die "el servidor no llega al modelo en $PUENTE:8080 (¿hay otro llama-server escuchando solo en 127.0.0.1? sh lab/scripts/llm-server.sh --parar y repite)"
    printf 'TRIAJE_CON_LLM=1\nLLM_BASE_URL=http://%s:8080\nLLAMA_EMBED_URL=http://%s:8082\n' "$PUENTE" "$PUENTE" | fijar
    reiniciar
    estado ;;
  ninguno)
    : | fijar
    reiniciar
    estado
    echo "   (los llama-server de este equipo siguen en marcha; se paran con sh lab/scripts/llm-server.sh --parar / --parar-embedder)" ;;
  *)
    die "uso: sh lab/demo-servidor/modelo.sh [pepo | local [gguf] | ninguno]" ;;
esac

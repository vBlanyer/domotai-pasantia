#!/bin/sh
# Reinicia el daemon MDR (--web) de un solo comando: mata el anterior, libera el puerto 8787 y
# relanza leyendo las alertas de Wazuh, RETOMANDO la traza más reciente de run/: la numeración sigue y
# las aprobaciones pendientes vuelven a la cola (se restauran desde la traza que se retoma).
#
#   sh lab/banco/reiniciar.sh                 # modo plantilla (rápido, ideal para probar la UI)
#   sh lab/banco/reiniciar.sh --traza-nueva   # empieza una traza nueva (la cola anterior no vuelve)
#   sh lab/banco/reiniciar.sh --con-llm       # EXPERIMENTAL: justificador LLM + RAG (necesita el llama-server;
#                                             #   sin GPU tarda minutos por alerta; sin servidor arranca sin LLM)
#   sh lab/banco/reiniciar.sh --agente        # EXPERIMENTAL: mitigación con el agente ReAct (mismos requisitos)
#   (cualquier flag extra de mdr.servicio.stream se pasa tal cual)
#
# Ctrl+C para detener. Requiere el banco levantado (sh lab/lab.sh up banco) y aprovisionado.
set -e
RAIZ=$(cd "$(dirname "$0")/../.." && pwd)
cd "$RAIZ"
export PYTHONPATH="$RAIZ:$RAIZ/backend${PYTHONPATH:+:$PYTHONPATH}"

PERFIL="backend/mdr/perfiles/bancario.yml"
HALLAZGOS="lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json"
WAZUH="clab-red-cliente-wazuh"
mkdir -p run
# --traza-nueva (en cualquier posición) se consume aquí; el resto de opciones pasa al daemon tal cual.
NUEVA=0
for a in "$@"; do
  shift
  if [ "$a" = "--traza-nueva" ]; then NUEVA=1; else set -- "$@" "$a"; fi
done
SALIDA=""
[ "$NUEVA" = 1 ] || SALIDA=$(ls -t run/trazas-*.jsonl 2>/dev/null | head -n 1)
[ -n "$SALIDA" ] || SALIDA="run/trazas-$(date +%F-%H%M).jsonl"

echo "→ deteniendo el daemon anterior (si hay)…"
# Patrón transicional (reorg 26/10): mata también un daemon arrancado con la ruta plana antigua.
pkill -9 -f "python3 -m mdr(\.servicio)?\.stream" 2>/dev/null || true
pkill -9 -f "tail -n0 -F /var/ossec/logs/alerts/alerts.json" 2>/dev/null || true
sleep 1

if ! docker ps --format '{{.Names}}' | grep -q "^${WAZUH}$"; then
  echo "✗ El contenedor '${WAZUH}' no está corriendo. Levanta el banco: sh lab/lab.sh up banco" >&2
  exit 1
fi

# Tras reiniciar el equipo el banco vuelve sin sus IPs 10.x ni sshd: el MDR no podría contener. Se dice y se para.
B="$RAIZ/lab/banco/banco.sh"
if [ -f "$B" ] && ! sh "$B" comprobar-red >/dev/null 2>&1; then sh "$B" comprobar-red; exit 1; fi
# El `tail` de las alertas corre DENTRO del contenedor de Wazuh: el pkill de arriba (en el host, sin
# permisos sobre procesos root del contenedor) no lo alcanza, y quedaba uno huérfano por reinicio.
docker exec "$WAZUH" pkill -f "tail -n0 -F /var/ossec/logs/alerts/alerts.json" 2>/dev/null || true

export TRIAJE_NODO_GESTION=clab-banco-mdr-siem
export TRIAJE_SSH_PLAZO_CONEXION=15   # bajo fuerza bruta el sshd del equipo tarda en aceptar; 5 s no bastaban
export TRIAJE_SALUD_CONTENEDOR=clab-banco-mdr-siem:/var/log/banco/salud.jsonl   # Estado de servicios: el monitor del banco
export TRIAJE_GEOIP="${TRIAJE_GEOIP:-lab/geo_demo/geoip-muestra.csv}"   # geolocalización: base de muestra del laboratorio
export TRIAJE_ASN="${TRIAJE_ASN:-lab/geo_demo/asn-muestra.csv}"         # ASN: base de muestra del laboratorio
echo "→ relanzando daemon --web (traza: ${SALIDA})"
echo "  Abre http://127.0.0.1:8787  ·  Ctrl+C para detener"
docker exec "$WAZUH" sh -c 'tail -n0 -F /var/ossec/logs/alerts/alerts.json' \
  | python3 -m mdr.servicio.stream - "$PERFIL" "$HALLAZGOS" --salida "$SALIDA" --web "$@"

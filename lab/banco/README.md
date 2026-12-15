# Laboratorio del banco

La red de `prototipo/perfiles/bancario.yml`, montada de verdad en Containerlab: servicios con
dependencias reales, un monitor de salud que ve las cascadas y cortafuegos sobre los que el conector
actúa. Diseño: `archivo/proceso-desarrollo/superpowers/specs/2026-09-21-laboratorio-banco-design.md`.

## Levantar

    sh lab/banco/construir-imagen.sh      # una vez
    sh lab/lab.sh up banco                # no convive con la red pequeña
    sh lab/banco/banco.sh aprovisionar    # minimo privilegio del conector (hace falta tras cada up)
    sh lab/banco/banco.sh test            # conectividad y salud (termina con error si algo falla)
    sh lab/banco/banco.sh comprobar-alertas  # Wazuh de punta a punta: una alerta 100200 de prueba
    sh lab/banco/banco.sh cascada core-db # ver una cascada real y su recuperación
    sh lab/banco/banco.sh vigilar         # panel en vivo: servicios en verde/rojo
    sh lab/banco/banco.sh atacar          # lanzador de ataques por número (para demos)
    sh lab/banco/banco.sh atacar continuo # SOAK: ataques variados sin fin, para probar el MDR en continuo
    sh lab/banco/banco.sh atacar lateral  # movimiento lateral: compromete un equipo y ataca desde él
    sh lab/banco/banco.sh atacar cadena   # recon -> fuerza bruta -> acceso del mismo origen (cadena)
    sh lab/lab.sh down banco

Cada nodo tiene su **propia clave SSH de host**: el `up` la genera una sola vez por contenedor (la imagen trae
una para todos). En un banco levantado antes de esto, `sh lab/banco/banco.sh claves-propias` y después
`aprovisionar`, que fija las huellas nuevas. `restaurar` quita también las IP que añaden los ataques con origen
rotado (antes se acumulaban y el asistente de red las encontraba como equipos).

## El banco como un cliente nuevo

Para ensayar la instalación desde cero sobre el banco (como el laboratorio oficina, pero con su red):

    sh lab/banco/banco.sh desaprovisionar   # equipos sin usuario triaje ni sudoers; sin clave del conector
    sh lab/banco/banco.sh mdr-nuevo         # perfil mínimo y traza propia en run/banco-nuevo/ (:8787)

1. **Conectividad → «Generar la clave del conector»** (se crea en mdr-siem).
2. **Asistente de red → Escanear** (las 8 redes del banco vienen precargadas; dirección de fuera
   `198.51.100.10`), revisar y **Validar y exportar**.
3. Copia `perfil.yml`, `postura.json` y `politica.yml` a `run/banco-nuevo/` y vuelve a ejecutar `mdr-nuevo`.
4. **Conectividad, equipo por equipo:** paquete de alta → `docker exec -i clab-banco-<equipo> sh < alta-<equipo>.sh`,
   «Leer la clave del host», comparar la huella, fijarla y «Probar».
5. Un ataque (`sh lab/banco/banco.sh atacar`) para ver la contención con el acceso dado a mano.

Para volver al banco de siempre: `sh lab/banco/banco.sh aprovisionar` y `sh lab/banco/reiniciar.sh` (perfil `bancario.yml`).

`comprobar-alertas` abre desde el auditor una conexión sin banner SSH a `web-banking:22`, espera
(hasta `ALERTAS_ESPERA_MAX` s, 120 por defecto) a que Wazuh levante la regla 100200 y falla si no llega.
Es inofensiva aunque el MDR esté en marcha: el auditor es un activo de gestión del perfil y el motor la
clasifica como actividad legítima (`fp_actividad_legitima`), sin contener nada.

Prueba manual completa (casos, limpieza y reinicio): [`docs/pruebas/08-laboratorio-banco.md`](../../docs/pruebas/08-laboratorio-banco.md).

`aprovisionar` es necesario después de **cada** `up`: containerlab recrea los contenedores desde
cero, así que el usuario `triaje` y su `sudoers` (que deja el aprovisionamiento) no sobreviven de
una sesión a otra. Ejecuta `lab/scripts/aprovisionar-minimo-privilegio.sh` contra los nodos sobre
los que actúa el conector (los ocho con servicio, más `fw-core` y `fw-edge`).

El conector ejecuta desde `mdr-siem` (la IP de gestión del perfil):

    export TRIAJE_NODO_GESTION=clab-banco-mdr-siem

**H3 (límite conocido):** el modo por contraseña del conector (`ejecutor_ssh_lab`) sigue fijo al
usuario `msfadmin` de la red pequeña (Metasploitable). En el banco solo funciona el modo por
clave (`ejecutor_por_defecto`, el que deja `aprovisionar`).

`AUDITOR_PUERTOS` se lee del entorno (la sesión del banco la fija para incluir los puertos
nominales del banco, p. ej. 1521/9000/48002). Recuerda hacer `unset AUDITOR_PUERTOS` después de
una sesión del banco, antes de volver a auditar la red pequeña — si no, el auditor de la red
pequeña escanearía también esos puertos.

## Como servicio (sin nadie delante)

`servicio-mdr.sh` hace en un solo paso lo que se hace a mano arriba, preparado para systemd (la unidad
`mdr-laboratorio.service`, que instala la variante laboratorio del despliegue en AWS, [`infra/aws/laboratorio`](../../infra/aws/laboratorio/README.md)):
baja y vuelve a levantar el banco, aprovisiona, comprueba (`test` y `comprobar-alertas`, que terminan
con error si algo falla) y arranca el daemon con las mismas variables que `reiniciar.sh`. La traza va a
un fichero fijo (`/var/lib/mdr/trazas-laboratorio.jsonl`), así que la cadena continúa entre arranques.
**Baja el banco y el Wazuh**: no lo ejecutes en un equipo donde los estés usando.

## Qué hay

| Pieza | Dónde |
|---|---|
| Nodos, IPs, servicios y dependencias (fuente única) | `lab/banco/red.py` |
| Servicio con salud transitiva | `lab/banco/servicio.py` |
| Monitor (línea de tiempo en `mdr-siem:/var/log/banco/salud.jsonl`) | `lab/banco/monitor.py` |
| Panel de salud en la terminal (lee el monitor) | `lab/banco/panel.py` |
| Logs a Wazuh | `lab/banco/reenviador.py` |
| Resultados de la fase 0 | `lab/banco/verificaciones.md` |

La dependencia `atm → middleware` existe aquí y **no** en el perfil, a propósito (caso K3).
Los puertos de los servicios son nominales: servicios HTTP que imitan el puerto del servicio real.

## Banco de pruebas (plan 2)

    python3 -m lab.banco.pruebas              # catálogo sin laboratorio (decision/inyectada/perfil), segundos
    python3 -m lab.banco.pruebas --con-vivo   # además los casos de extremo a extremo (necesita el banco levantado)
    python3 -m lab.banco.pruebas --caso K1 --con-vivo
    python3 -m lab.banco.pruebas --guias      # genera docs/pruebas/banco/<caso>.md

Cada caso declara su **nivel**: `decision` (clasificación y filtro, llamando al motor sin lab),
`inyectada` (una acción entregada al filtro del perfil, sin lab), `perfil` (solo lógica del perfil) o
`vivo` (extremo a extremo por Wazuh y el conector). Resultados: **OK**, **FALLO**, **BLOQUEADO** (el
laboratorio no estaba limpio) y **OMITIDO** (falta un requisito, p. ej. el modelo). K1 codifica en su
propia expectativa un fallo conocido del prototipo (predice cascada `[]` aunque los servicios caen de
verdad): cuenta OK mientras el fallo persista. Catálogo y diseño: spec §4 y §6.

El catálogo (`lab/banco/casos.py`) y el ejecutor (`lab/banco/pruebas.py`) cubren clasificación, filtro
por perfil, cascada y los cinco casos de extremo a extremo de la guía manual; los casos que exigen el
modelo LLM o carga a escala quedan como OMITIDO. La última corrida completa (21 OK) está en
`lab/campañas/2026-09-22-banco-regresion/`.

## Aislamiento (endurecido en la revisión final)

`internet` pierde su ruta por defecto real y bloquea la salida por `eth0` (la red de gestión de
Docker le da salida real de otro modo; ver la cabecera de `lab/topologias/banco.clab.yml`). Cada
nodo del plano de datos añade además, en cada `up`, `iptables -A INPUT -i eth0 -p tcp -j DROP`:
sshd y los servicios HTTP nominales solo son alcanzables por el plano de datos (10.x, a través de
`fw-edge`/`fw-core`), no directamente por la red de gestión — sin esta regla, cualquier nodo con
acceso a la red de gestión se saltaba los dos cortafuegos. `docker exec` y el syslog UDP hacia
Wazuh no usan esa red y no se ven afectados. Detalle y evidencia en vivo en
`lab/banco/verificaciones.md` (sección final).

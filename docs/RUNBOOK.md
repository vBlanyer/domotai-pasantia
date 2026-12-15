# Cómo arrancar y probar el sistema

Runbook operativo del MDR: cómo levantar todo, qué pantallas hay (terminal, web, lanzador de ataques,
panel de salud, banco de pruebas) y cómo apagarlo. Para el detalle de cada prueba, ver
[`docs/pruebas/`](pruebas/README.md); para el laboratorio del banco, [`docs/pruebas/08`](pruebas/08-laboratorio-banco.md)
y el [README del banco](../lab/banco/README.md); para la consola web, [`docs/pruebas/09`](pruebas/09-tablero-web.md).

El sistema **no detecta** ataques: **refina** las alertas que genera un SIEM (aquí Wazuh emula el del
cliente). El escenario insignia es el **laboratorio del banco** (14 nodos en Containerlab); todo lo de abajo
usa ese escenario.

---

## 1. Requisitos

| Para… | Necesitas |
|---|---|
| El motor y sus pruebas | **Python 3** (probado en 3.14) + **PyYAML**. Sin pip/venv/pytest. |
| El laboratorio (demo en vivo) | **Docker** + **Containerlab**. |
| La consola web (React) | **Node.js** + **npm** (solo para `frontend/`; el núcleo sigue Python). |
| Justificación con LLM (`--con-llm`) | Entorno conda con `llama.cpp` + el modelo `modelos/llama-3.2-1b-q4.gguf` (o servidor remoto Pepo). **Opcional**: sin él, la justificación es por plantilla, instantánea. |

Todos los comandos se ejecutan **desde la raíz del repositorio**, salvo los de `frontend/` (que lo indican).

---

## 2. Arrancar el sistema (laboratorio del banco)

```bash
# 2.1 Construir la imagen de los nodos (una sola vez)
sh lab/banco/construir-imagen.sh

# 2.2 Levantar el banco: 14 nodos + Wazuh + monitor de salud (arranca solo)
sh lab/lab.sh up banco

# 2.3 Aprovisionar el mínimo privilegio del conector — HAY QUE HACERLO TRAS CADA `up`
sh lab/banco/banco.sh aprovisionar

# 2.4 Comprobar que todo está sano (conectividad + servicios)
sh lab/banco/banco.sh test
```

Si `aprovisionar` o `test` fallan, ve a [§7 Problemas](#7-solución-de-problemas).

`sh lab/banco/banco.sh comprobar-alertas` comprueba además que Wazuh genera alertas de punta a punta
(útil antes de una demo). Para dejarlo todo como servicio, sin nadie delante: `lab/banco/servicio-mdr.sh`
(ver [lab/banco/README.md](lab/banco/README.md)).

**El daemon (el motor MDR)** lee las alertas de Wazuh por stdin y decide. Antes, exporta el nodo de
gestión para que el conector ejecute desde `mdr-siem`:

```bash
export TRIAJE_NODO_GESTION=clab-banco-mdr-siem

docker exec clab-red-cliente-wazuh sh -c 'tail -n0 -F /var/ossec/logs/alerts/alerts.json' \
  | PYTHONPATH=.:backend python3 -m mdr.servicio.stream - backend/mdr/perfiles/bancario.yml \
      lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json --web
```

- `-` = la fuente es **stdin** (la cola de alertas de Wazuh).
- `--web` levanta además el **visor web** en `http://127.0.0.1:8787` (ver §3B). Quítalo si solo quieres terminal.
- El daemon queda escuchando; cada alerta que Wazuh levante se decide y, si hace falta humano, pide aprobación.

---

## 3. Las pantallas / interfaces

### A. Terminal — el daemon (siempre)

La salida de `PYTHONPATH=.:backend python3 -m mdr.servicio.stream …` es la vista principal:
- **Feed de decisiones:** una línea por incidente (clase, confianza, acción propuesta/final, filtro del
  perfil, impacto y cascada).
- **Menú de aprobación:** cuando una decisión requiere humano, aparece `[1] Aprobar · [2] Rechazar ·
  [3] Reclasificar` (o `¿aprobar la ejecución? [s/N]` en la escalada del agente). Se responde por el
  **teclado de la terminal** (`/dev/tty`), aunque las alertas entren por el *pipe*.
- **Supresión:** si el mismo ataque `(IP, familia)` ya se decidió, las repeticiones salen como
  `↩ … ya decidido · +N suprimida(s)` en vez de volver a preguntar (desactivable con `--sin-supresion`).
- Al salir (`Ctrl+C`), imprime un resumen (alertas, incidentes, aprobadas/rechazadas, ejecutadas, suprimidas).

### B. Web — el visor React (con `--web`)

Consola visual que consume la misma API del daemon (tema claro/oscuro). **Catorce vistas en el menú**
(el detalle de cada una está en el [manual de usuario](docs/07-fase7-documentacion-e-informe-final/manual-de-usuario.md)):
Panel (salud y lo que le toca al analista), **Consola** (el registro vivo del daemon y el diario del
operador), Aprobaciones (aprobar/rechazar/reclasificar desde el navegador), **Contenciones activas**
(qué sigue bloqueado, reconstruido de la traza; **pausar la automatización** —*kill switch*, que
persiste tras un reinicio—, des-bloqueo en masa y **revertir una contención concreta**), Decisiones (el
historial, con justificación, MITRE y pasajes del RAG), Incidentes (campañas por bloque /24, con
responsable y estado), Red (mapa de la red del cliente por zonas, con su ficha por equipo), Ubicaciones
(origen de los ataques por país, con la base de `TRIAJE_GEOIP`), **Watchlist**, Trazas (registro completo
y verificación de la cadena), Informe (indicadores y PDF por periodo), Políticas de respuesta (quitar
automatización por familia, zona o equipo), Conectividad (cómo entra el conector en cada equipo) y
Estado de servicios. El daemon expone además `GET /healthz` con su propia salud (para un monitor).

- **En vivo (lo normal):** con el daemon lanzado con `--web`, abre **`http://127.0.0.1:8787`**. El visor ya
  está construido y lo sirve el propio daemon. `--web 9000` usa otro puerto.
- **Desarrollo del visor** (recarga en caliente): en otra terminal,
  ```bash
  cd frontend && npm install      # una sola vez
  npm run dev                  # Vite en http://127.0.0.1:5173 (habla con el daemon en :8787 por CORS)
  # El daemon solo acepta ese origen dev si se le pide: arranca con  TRIAJE_CORS_DEV=5173
  # (en producción el puerto dev NO está permitido: otro proceso local podría ligarlo y heredar el CORS)
  ```
- **Reconstruir el visor** tras cambiar su código: `cd frontend && npm run build` (genera `frontend/dist`, que
  sirve el daemon).
- **Enriquecimiento del origen (offline por defecto):** el país sale de la base de `TRIAJE_GEOIP` (CSV
  `inicio,fin,país`, p. ej. DB-IP Lite; `reiniciar.sh` usa la de muestra del laboratorio,
  `lab/geo_demo/geoip-muestra.csv`; sin base, ningún país). ASN y organización, de la de `TRIAJE_ASN`
  (`inicio,fin,AS,organización`, p. ej. DB-IP ASN Lite; en el laboratorio, `lab/geo_demo/asn-muestra.csv`).
  Todo **sin egreso**. El **DNS inverso** del perfil del atacante está **apagado**: se activa con
  `TRIAJE_RDNS=1` al arrancar el daemon (una consulta DNS es egreso; solo IP pública, bajo demanda).
  Sin esa variable el botón «Resolver» del perfil responde «sin resolución».

**Aprobaciones es una cola no bloqueante:** cuando una decisión necesita humano, se **encola** y el
daemon **sigue procesando** (no se estanca esperándote). El panel muestra la **lista** de pendientes
**ordenada por severidad**; resuelves en el orden que quieras. Cada tarjeta trae la info, la Consecuencia
(en rojo si hay cascada) y los botones **Aprobar · Rechazar · Reclasificar** (reclasificar abre las clases).
Si el mismo ataque sigue llegando mientras esperas, la tarjeta lo marca (`sigue atacando · +N`). Un clic en
Aprobar ejecuta la contención real (`iptables`) por el conector y escribe la traza en ese momento (la traza
queda en **orden de finalización**). Es local (`127.0.0.1`), valida `Host` y `Origin` (anti DNS-rebinding
y anti-CSRF: un POST de aprobación solo se acepta desde el propio origen localhost, y CORS no es `*`) y
tiene **acceso opcional por token**: con `TRIAJE_CONSOLA_TOKEN` (compartido) o `TRIAJE_CONSOLA_OPERADORES` (uno por
analista) pide token al entrar; sin ellos queda abierta, como en el laboratorio (ver el manual de usuario, §5). En modo
`--agente` el agente ReAct decide la estrategia (**contiene primero en el equipo atacado** y escala al
cortafuegos solo si ese salto falla) y **respeta el filtro del perfil igual que el modo determinista**: aplica
en automático lo que el perfil permite (p. ej. bloquear a un atacante externo en el host atacado) y **pregunta
solo lo que el perfil retiene** (el salto al cortafuegos perimetral, un activo interno, el plano de gestión).
Además **no congela el daemon**: cada incidente se resuelve en su propio hilo, así que el daemon sigue triando y
varias tarjetas pueden coexistir en el panel (cada una con su contexto). Una repetición del mismo ataque
mientras el agente sigue pendiente **no abre un segundo agente**: se suprime y se cuenta.

### C. Lanzador de ataques por número (para demos)

En **otra terminal**, un menú para disparar ataques y verlos decidir en el daemon/visor:

```bash
sh lab/banco/banco.sh atacar
```

Lista los casos vivos; eliges por número, lo lanza (respeta los 60 s de silencio de la regla 5763 de Wazuh
entre ataques) y ofrece deshacer/restaurar. Cubre las **diez familias** que el motor tría (13 ataques:
los de red de siempre más los **ataques de host**, cuya respuesta no es bloquear una IP de origen), cada
una con su conducta de respuesta:

**Ataque a medida (tecla `a`):** además de los casos guionizados, eliges tú el **equipo objetivo** (los 10
nodos del banco), el **servicio/tipo de ataque** (fuerza bruta SSH, reconocimiento, telnet o explotación web
SQLi — la web solo se ofrece en equipos con servicio HTTP) y el **origen** (internet o cualquier equipo
interno, p. ej. taquilla contra web-banking como el caso A1). Reutiliza los mismos ataques que los casos
guionizados; funciona con la rotación `r`, la espera de 60 s y el deshacer igual que el resto. Si el MDR no
llegó a bloquear (lo rechazaste, o fue amenaza enrutada), el deshacer no encuentra regla que quitar: usa
`sh lab/banco/banco.sh restaurar` para dejar el banco limpio.
- **D1/A1/K1/E1** — acceso a credenciales (fuerza bruta SSH): contener / retener / escalar.
- **RECON** — reconocimiento (escaneo SSH): VP, contiene.
- **EXPLOIT** — explotación conocida (SQLi web): `amenaza_enrutada`, **enruta** a un equipo (no contiene).
- **TELNET** — servicio expuesto (telnet señuelo en atm): VP, contiene. (En web-banking, donde telnet NO
  está expuesto, el motor lo descartaría como falso positivo — el auditor distingue por activo.)
- **CUENTA** — abuso de cuenta (alta de `backdoor`): bloquear la **cuenta** (`FORZAR_CAMBIO_PASS`), humano.
- **FIM** — integridad de ficheros (syscheck): **aislar** el host en cuarentena en el borde, humano.
- **DOS** — denegación de servicio (flood): **acotar la banda** (`LIMITAR_BANDA`) en la víctima, humano.
- **INTRUSION** — acceso consumado (login tras fuerza bruta): **cortar la sesión viva** (`MATAR_CONEXION`).
- **EXFIL** — exfiltración/C2 (conexión a destino malicioso): **bloquear el destino** en el borde, humano.
- **MALWARE** — malware/rootkit (veredicto tipo VirusTotal): **aislar** el host, humano.
- **SQLI/SWIFT/HSM** — ataques por servicio (Oracle 1521, SWIFT 48002, HSM 9000): SQLi **enruta** a appsec;
  SWIFT y HSM (sondeo/acceso no autorizado a un servicio crítico) **bloquean la IP** (familia `reconocimiento`;
  `servicio_expuesto` solo lo alcanza telnet sin tocar el motor). Cada uno con su regla local y, los
  contenidos, su decoder para sacar la IP del atacante.
- **LAT/CAD** — campañas de varios pasos (ver abajo).

**Campañas (`banco.sh atacar lateral|cadena`):**

```bash
sh lab/banco/banco.sh atacar lateral [origen] [destino]   # def. taquilla -> web-banking
sh lab/banco/banco.sh atacar cadena  [destino]            # def. web-banking
```

- **lateral:** compromete el `origen` interno (acceso consumado en él) y luego ataca **desde** él al
  `destino`. El MDR lo etiqueta «movimiento lateral» con la parte 2 de la correlación; sin ella, un ataque
  interno más. También entra en el soak (`atacar continuo`).
- **cadena:** recon -> fuerza bruta -> acceso consumado contra el `destino`, los tres desde la **misma IP
  externa**, para ejercitar la correlación de cadena del origen (necesita la rama de esa correlación para
  verse etiquetada; sin ella, tres incidentes del mismo origen).

> **Al tocar las reglas de Wazuh** (`lab/wazuh/local_rules_banco.xml`, `local_decoder_banco.xml`): el banco
> las recarga al levantar Wazuh. Si cambias una regla con el banco ya en marcha, reinicia Wazuh
> (`banco.sh down && banco.sh up`, o recarga el ruleset del contenedor) para que surtan efecto.

**IP de origen rotativa (tecla `r`):** por defecto cada caso ataca desde su IP fija (p. ej. D1 desde
`198.51.100.10`), así que al repetirlo choca con el bloqueo automático y con la supresión del MDR y "no pasa
nada". Con `r` enciendes la **rotación**: cada ataque sale desde una IP nueva de la misma subred del atacante
(`198.51.100.11`, `.12`, …) atando el cliente SSH a esa IP; Wazuh la ve como origen distinto, así que puedes
**re-lanzar el mismo ataque cuantas veces quieras** (cada uno genera su propio bloqueo, como un atacante real
que rota IPs) y **sin esperar los 60 s**. El deshacer retira el bloqueo de la IP rotada correspondiente.

### D. Panel de salud en la terminal

Vista de los servicios en verde/rojo con dependencias y últimos cambios (lo mismo que el panel Salud del
visor, pero en texto):

```bash
sh lab/banco/banco.sh vigilar
```

### E. Banco de pruebas automático (regresión, sin operar a mano)

Corre el catálogo de casos y da un veredicto por caso (OK/FALLO/BLOQUEADO/OMITIDO):

```bash
python3 -m lab.banco.pruebas              # niveles decision/inyectada/perfil, sin lab, segundos
python3 -m lab.banco.pruebas --con-vivo   # además los casos de extremo a extremo (banco levantado)
python3 -m lab.banco.pruebas --guias      # regenera una guía por caso en docs/pruebas/banco/
```

---

## 4. Flags del daemon (`prototipo.servicio.stream`)

```
PYTHONPATH=.:backend python3 -m mdr.servicio.stream <fuente> <perfil> <hallazgos> [flags]
```

- `<fuente>`: `-` (stdin, lo normal con el pipe de Wazuh) o la ruta de un fichero de alertas.
- `<perfil>`: `backend/mdr/perfiles/bancario.yml` (banco) · `<hallazgos>`: los del auditor del banco.

| Flag | Efecto |
|---|---|
| `--web [puerto]` | Levanta el visor web (por defecto `8787`). |
| `--con-llm` / `--sin-llm` | Justificación con el LLM 1B real / por plantilla (rápida). Por defecto sin LLM. |
| `--agente` | Mitigación con el agente ReAct (contiene en el host atacado, escala al cortafuegos solo si falla; respeta el filtro del perfil: auto lo permitido, pregunta lo retenido; con `--web`, cada incidente en su hilo). |
| `--ventana-agrupacion N` | Segundos para agrupar alertas en incidentes (por defecto 5). |
| `--salida F` | Fichero de traza (por defecto `run/trazas-stream.jsonl`). Usa uno nuevo para una cadena limpia. |
| `--sin-supresion` | Desactiva la supresión de repetidos (audita cada alerta). |
| `--sin-lab` | No usa el laboratorio (ejecutor simulado); para probar el motor sin Docker. |
| `--una-vez` | Procesa un fichero FINITO hasta el final y sale (para pruebas/demos/reproceso puntual), en vez de seguirlo como `tail -f`. |
| `--escuchar host:puerto` · `--permitir IP,…` · `--tls-cert/-clave` · `--tls-ca` | Recepción de alertas por red (SIEM remoto) con lista blanca (obligatoria fuera de loopback) y TLS opcional; con `--tls-ca`, mTLS (exige cert de cliente). Ver [deploy/README.md](deploy/README.md). |

### El asistente de red y el laboratorio `oficina`

`sh lab/oficina/oficina.sh up` levanta una red que el MDR no conoce y `sh lab/oficina/oficina.sh mdr` arranca
el daemon con un perfil mínimo (`run/oficina/perfil.yml`), `TRIAJE_NODO_GESTION=clab-oficina-mdr` y los
opt-in de laboratorio (`TRIAJE_ASISTENTE_ABIERTO`, `TRIAJE_CONECTIVIDAD_ABIERTA`). El escaneo de la vista
Asistente de red tarda unos 5 minutos a ritmo suave. Recorrido: manual de usuario, sección 22; plan:
[plan-asistente-de-red.md](docs/05-fase5-implementacion-del-prototipo/plan-asistente-de-red.md).

### La política de la empresa (`TRIAJE_POLITICA`)

Con `TRIAJE_POLITICA=<politica.yml>`, el daemon lee al arrancar la política de la empresa (en quién se
confía, qué se automatiza, qué no se toca nunca) y la fusiona con el perfil; si no existe, no es válida
o repite una regla del perfil, **no arranca** y dice por qué. Cada arranque deja un registro
`politica_cargada` en la traza (versión, quién la aprobó y la huella del fichero). Los perfiles del
laboratorio llevan las reglas dentro, así que por defecto no se usa. Para probarla con el banco:

```
cp backend/mdr/perfiles/bancario.yml run/bancario-tecnico.yml
PYTHONPATH=.:backend python3 -m mdr.herramientas.politica migrar --perfil run/bancario-tecnico.yml --salida run/politica.yml
TRIAJE_POLITICA=run/politica.yml PYTHONPATH=.:backend python3 -m mdr.servicio.stream - run/bancario-tecnico.yml <hallazgos> --web
```

Plan y decisiones: [plan-politica-empresa.md](docs/05-fase5-implementacion-del-prototipo/plan-politica-empresa.md).

### Recortes ante fallos de contención

Fases 4–6 de [docs/05-fase5-implementacion-del-prototipo/plan-manejo-fallos-contencion.md](docs/05-fase5-implementacion-del-prototipo/plan-manejo-fallos-contencion.md). No cambian qué se contiene: solo ahorran conexiones que no podían servir. Los cinco se validaron en el banco el 11/11/2026 ([resultados](evaluacion/resultados/validacion-recortes-2026-11-11/README.md)): ninguna contención se pierde. Van **encendidos por defecto** y se apagan con `=0`; los tres que dependen de la consola no hacen nada sin datos de Conectividad. Para repetir la validación: `python3 -m lab.banco.validar_recortes` con el banco levantado y aprovisionado.

| Variable | Efecto |
|---|---|
| `TRIAJE_FALLO_RAPIDO` | Si la primera conexión ni entra en el equipo (clave del host desconocida o cambiada, clave del conector rechazada, inalcanzable, conector sin clave), no se repite contra ese equipo; la escalada sigue igual. |
| `TRIAJE_PRECHECK_APROVISIONADO` | No intenta en un equipo que la consola sabe sin clave del host fijada: queda como fallo «equipo sin aprovisionar» y, si la acción es sobre el origen, escala. |
| `TRIAJE_ESCALADA_SOLO_APROVISIONADOS` | Salta los destinos de escalada sin clave del host fijada y lo anota («salto omitido»); sin destinos, la contención queda fallida, a la vista del analista. |
| `TRIAJE_MEMORIA_FALLOS` | Tras 3 fallos seguidos de acceso a un equipo (inalcanzable o clave rechazada) en 5 min, deja de intentar ahí: se escala directo o queda fallida, con UNA alerta «el MDR no tiene acceso a X» en «Te toca» y Conectividad; se reprueba cada 60 s (SSH sin sudo, `true`) y se cierra al primer acceso. Nunca por clave del host cambiada, sudo ni contramedida. |
| `TRIAJE_ACCION_NO_EJECUTABLE` | Si la última prueba de Conectividad (vigente y de menos de 24 h) dice que el envoltorio `mdr-accion` del equipo no tiene la regla de la acción (otro papel o un alta antigua), no se intenta: escala (acciones sobre el origen) o queda fallida con el motivo. La decisión del motor no cambia. |

### Probar `--con-llm` y `--agente` con Claude Code (solo pruebas)

Si el portátil no mueve el modelo local, `lab/scripts/llm_claude.py` ocupa el puerto del
`llama-server` (8080) y genera con `claude -p`, con tu sesión de Claude Code y sin API key. El
prototipo no cambia: el justificador, el RAG agéntico y el agente le hablan como al modelo local.

```bash
sh lab/scripts/llm-server.sh --parar                 # si el llama-server ocupa el 8080
sh lab/scripts/llm-server.sh --embedder              # embeddings del RAG, locales (opcional)
python3 lab/scripts/llm_claude.py &                  # Haiku por defecto; --modelo sonnet
sh lab/banco/reiniciar.sh --con-llm --agente
```

- Cada llamada tarda unos 8–15 s con Haiku (el 1B local, 70–98 s).
- La traza lo marca: `version_justificador` = `llm-10e:claude-code-haiku`.
- **Solo con el banco sintético:** los prompts salen hacia Anthropic. Nunca con datos de un cliente.
- **No vale para el informe:** no es el modelo que se despliega y no es reproducible (sin
  temperatura 0, RNF-03). Las métricas del LLM se miden con el modelo local
  (`docs/pruebas/evaluar-llm-en-gpu.md`).
- Gasta la cuota de tu plan de Claude: unas 2 llamadas por alerta en el justificador y varias por
  incidente en el agente.
- El banner del daemon sigue diciendo «modelo local (experimental)»: lo que vale es la traza.

---

## 5. Una demo completa (tres terminales)

```
Terminal 1 — daemon + web:
  export TRIAJE_NODO_GESTION=clab-banco-mdr-siem
  docker exec clab-red-cliente-wazuh sh -c 'tail -n0 -F /var/ossec/logs/alerts/alerts.json' \
    | PYTHONPATH=.:backend python3 -m mdr.servicio.stream - backend/mdr/perfiles/bancario.yml \
        lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json --web
  → abre http://127.0.0.1:8787

Terminal 2 — salud (opcional):
  sh lab/banco/banco.sh vigilar

Terminal 3 — lanzar ataques:
  sh lab/banco/banco.sh atacar
  → elige, p. ej., A1 (interno, se retiene): aparece en Aprobaciones (web) y en el menú de la Terminal 1.
    Apruébalo/recházalo; la decisión pasa a Decisiones y a Trazas.
```

---

## 6. Apagar y limpiar

```bash
# Bajar el banco (y Wazuh)
sh lab/lab.sh down banco

# Quitar las variables de sesión (importante antes de volver a la red pequeña)
unset TRIAJE_NODO_GESTION AUDITOR_PUERTOS
```

---

## 7. Solución de problemas

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| `aprovisionar` falla con «no se pudo leer la clave del host» | Contenedores rancios de un deploy anterior → el `up` no reasignó las IPs 10.x del plano de datos | `sh lab/banco/banco.sh down && sh lab/lab.sh up banco && sh lab/banco/banco.sh aprovisionar` (redeploy limpio) |
| El daemon no muestra nada tras un ataque | La regla 5763 de Wazuh se silencia 60 s tras dispararse | Espera ~60 s y repite (el lanzador `atacar` ya lo respeta) |
| Servicios caídos tras aprobar un ataque interno (p. ej. K1 tumba la cascada) | El bloqueo `iptables` que aplicó el MDR cortó una dependencia legítima | `sh lab/banco/banco.sh restaurar` (quita los bloqueos de ataque y reinicia los servicios, sin `down`/`up`) |
| El conector falla en todos los nodos | Falta `aprovisionar` tras el último `up`, o falta el `export TRIAJE_NODO_GESTION` | Ejecuta ambos (§2.3 y el `export`) |
| El visor muestra «sin conexión con el daemon» | El daemon no corre con `--web`, o el puerto no coincide | Lanza el daemon con `--web`; en `npm run dev`, el daemon debe estar en `:8787` |
| `Address already in use` al lanzar `--web` | Ya hay un daemon en ese puerto | Cierra el anterior, o usa `--web <otro-puerto>` |
| «La red pequeña está levantada» al hacer `up banco` | Las dos redes no conviven | `sh lab/lab.sh down` y reintenta |
| Una regla local NUEVA de Wazuh (100xxx) no dispara | El guard de `wazuh-run.sh` (`grep id="100200"`) ve las reglas viejas ya montadas y **no recarga** en un Wazuh vivo | `docker rm` del contenedor de Wazuh + `wazuh-run.sh up` (o edita `local_rules.xml` en caliente dentro del contenedor y reinicia el manager) |
| Tras relevantar Wazuh no llega ninguna alerta | El contenedor nuevo (`clab-red-cliente-wazuh`) salió con **otra IP** y los reenviadores siguen apuntando a la vieja | Re-apunta los reenviadores a `W:514` (la IP actual del contenedor) |
| `Trazas` en el visor dice «cadena rota» | El fichero de traza por defecto arrastra registros viejos (previos al encadenado) | Arranca el daemon con `--salida run/trazas-banco-$(date +%F).jsonl` (cadena limpia) |

---

## 8. Alternativas: la red pequeña y la demo portátil

**Demo portátil (sin Containerlab):** el ciclo completo —decisión, aprobación humana, contención
SSH real, verificación y reversión— corre en **Docker plano** en cualquier máquina, construyendo la
imagen sola. Es la prueba de portabilidad (no sustituye al banco: sin topología enrutada):

```bash
sh lab/portatil/demo.sh          # ciclo completo; responde 1 para aprobar
sh lab/portatil/demo.sh down     # apagar
```

Ver [lab/portatil/README.md](lab/portatil/README.md) (incluye la variante viva con Wazuh).

**Demo de geolocalización (sin contenedores):** en el laboratorio real los ataques vienen de IPs del
lab (`10.x`) y de documentación (`198.51.100.x`) que —por diseño honesto— **no geolocalizan**, así que
la vista «Ubicaciones» sale vacía. Esta demo **simula** el caso de producción: inyecta una campaña
**sintética** de ataques con IPs **públicas** de ~12 países (de la misma tabla de muestra que usa el
enriquecimiento) por el **pipeline real** (normalizador → motor → traza → visor), para que el mapa se
encienda en vivo. Solo Python; no toca el motor ni el corpus (traza aparte, `run/trazas-geo-demo.jsonl`):

```bash
sh lab/geo_demo/geo-demo.sh                  # arranca el daemon web y va inyectando ataques (Ctrl-C para)
sh lab/geo_demo/geo-demo.sh --pausa 0.3 --por-pais 2   # más denso / más rápido
TRIAJE_RDNS=1 sh lab/geo_demo/geo-demo.sh    # además resuelve el DNS inverso (egreso, opt-in)
```

Luego abre `http://127.0.0.1:8787` → **Ubicaciones** (mapa por país), **Decisiones** (país + ASN + rDNS)
y **Contenciones activas** (la demo corre con `--sin-lab`, el ejecutor **simulado**, porque no hay
contenedores que contener; así los bloqueos se ven «contenidos» en vez de «fallidos»). Es un escenario
claramente etiquetado («[DEMO SINTÉTICA]» en el evento crudo), no tráfico real.

**La red pequeña (sin banco):** el motor también corre sobre la red pequeña del cliente
(Metasploitable + Wazuh):

```bash
sh lab/lab.sh up                                    # topología red-cliente
python3 lab/scripts/demo-agente-escalado.py --autonomo   # demo del agente de mitigación
sh lab/lab.sh down
```

No conviven las dos redes a la vez (comparten la red de gestión); `lab.sh` lo protege.

---

## 9. Probar las suites (antes de fusionar)

```bash
# Núcleo Python (motor, evaluación, dataset, banco, demo portátil, demo de geolocalización)
for d in backend/tests evaluacion/tests lab/dataset/tests lab/banco/tests lab/portatil/tests lab/geo_demo/tests; do \
  PYTHONPATH=. python3 -m unittest discover -s "$d" -t . 2>&1 | tail -1; done

# Visor React
cd frontend && npm run typecheck && npm run test && npm run build
```

Todo debe dar `OK` / verde.

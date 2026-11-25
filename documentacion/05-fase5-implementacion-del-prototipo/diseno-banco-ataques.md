# Diseño: lanzador de ataques del banco, versión 2

Estado: propuesto el 25/11/2026, pendiente de aprobación. Alcance aprobado por el usuario: los tres
frentes completos (consola, ataques nuevos incluido lateral, servicios reales con su regla de Wazuh).

## Por qué

El lanzador de ataques del banco (`lab/banco/demo.py`, `casos.py`, `banco.sh atacar`) cubre las 10
familias, pero el usuario pide tres mejoras:

1. **La consola donde se lanza el script** («logs»): que cada ataque se lea de un vistazo —qué familia,
   de dónde a dónde, contra qué servicio y qué se espera que haga el MDR—, y un resumen final más útil.
2. **Más ataques**, incluido **movimiento lateral** (un equipo propio comprometido que ataca a otro) y la
   **cadena completa** de un mismo origen, para ejercitar la correlación nueva (cadena del origen; y la
   parte 2, movimiento lateral, cuando esté).
3. **Ataques a todos los servicios**: hoy casi todo va contra web-banking por SSH o web. Se quiere un
   ataque por cada servicio del banco (SWIFT 48002, Oracle 1521, HSM 9000, ATM 8080, middleware 8443…),
   con su firma, de modo que el MDR lo **detecte** y lo clasifique.

## Objetivos

- Consola clara y un resumen por familia, por servicio y por origen.
- Un catálogo de ataques más amplio: lateral, cadena completa, bloqueo de cuenta, y uno por servicio.
- Que cada servicio tenga un ataque que el MDR ve de verdad (regla de Wazuh), mapeado a una de las 10
  familias existentes.
- No romper lo que hay: el menú, `auto`, `continuo`/soak y la suite `lab/banco/tests` siguen funcionando.

## No objetivos y anti-objetivos

- **No inventar familias nuevas en el MDR.** El motor tiene 10 familias fijas; cada ataque de servicio
  se mapea a una de ellas por el grupo de su regla de Wazuh (vía `adaptador_wazuh.familia_de`).
- **No tocar el motor ni el visor.** Esto es solo el laboratorio: `lab/banco/` y las reglas de Wazuh.
- **No depender de la parte 2 de la correlación** para lanzar el lateral: el ataque se lanza igual; que el
  MDR lo etiquete «lateral» llegará con esa parte. Hoy sale como ataque interno.
- **No `--network host` ni el socket de Docker**: los ataques salen por `docker exec` como hoy.

## Constraints

- Python 3, biblioteca estándar (lo que se copia a la imagen `banco-nodo` es autónomo).
- Las reglas nuevas van en `lab/wazuh/local_rules_banco.xml`; un ataque de servicio inyecta una línea con
  su `program_name` en el auth.log que el reenviador manda a Wazuh (mismo patrón que C2/malware/FIM/DoS).
- Reiniciar Wazuh tras cambiar reglas (lección del RUNBOOK): el arranque del banco las recarga.
- Los servicios ya escuchan HTTP en su puerto nominal (`servicio.py`): «servicios reales» ya se cumple;
  lo que falta es el **ataque con firma** contra cada uno y su regla.

## Enfoques considerados (consola)

- **A — Una capa narradora separada (elegido).** Un módulo `lab/banco/consola.py` con el formato de los
  mensajes (cabecera, líneas de comando, resumen), que `demo.py` usa. Deja `ejecutor_detallado` como la
  pieza que narra el `docker exec`, y añade la cabecera por ataque y el resumen por encima. Testeable sin
  Docker (se le pasa un `escribir`).
- **B — Formatear dentro de `demo.py`.** Menos ficheros, pero `demo.py` ya tiene 590 líneas y mezcla
  lanzamiento con presentación. Se descarta por claridad.

Elegido A.

## Frente 1 — Consola

`lab/banco/consola.py` (nuevo), funciones puras `(… ) -> str` que `demo.py` imprime con su `escribir`:

- **Cabecera por ataque:** `▶ [n] FAMILIA · origen → destino · servicio:puerto` y una segunda línea
  `   espera del MDR: <acción> (<automática|humano|enrutada>)`. El «espera del MDR» sale de un mapa
  familia → respuesta (ya existe la info en `casos`/catálogo).
- **Agrupar** preparación (`· prepara: …`), ataque (`↳` del comando, ya está) y deshacer (`· deshace: …`).
- **Resumen final** con tres cortes: por familia, por **servicio atacado** y por origen; además lo que ya
  da (total y tally por id).
- **Opcional, tras cada ataque:** «Wazuh: ✓ visto (regla NNN)» consultando las últimas líneas de
  `alerts.json` del contenedor Wazuh con un plazo corto; si no se puede, se omite sin fallar.

Las banderas `-q`/`--sin-detalle` siguen silenciando el detalle del comando; la cabecera y el resumen se
mantienen (son el valor, no el ruido).

## Frente 2 — Ataques nuevos

En `casos.py` y `demo.py`:

- **Movimiento lateral** (`banco.sh atacar lateral [origen] [destino]`, y opción en el menú): una
  **campaña** de dos pasos — (1) comprometer el origen interno (acceso consumado en, p. ej., taquilla),
  (2) lanzar fuerza bruta/ِexploit **desde** ese equipo contra el destino (web-banking, core-db). Reutiliza
  `caso_a_medida` con `origen_nodo` interno. La consola lo narra como campaña.
- **Cadena completa de un origen** (`banco.sh atacar cadena [destino]`): recon → fuerza bruta → acceso
  consumado, todo desde la **misma IP externa**, con pausas. Son las TRES familias que encadena
  `CadenaOrigen` (`FASE_DE_FAMILIA`); la exfiltración NO entra, porque su origen es el host interno que
  baliza (contrato de la familia y de su decoder `banco-ids-c2`), no el atacante. La prueba EN VIVO de
  esta cadena necesita la rama `feat/correlacion-cadena` fusionada; el ataque se lanza igual sin ella.
- **Bloqueo de cuenta** (familia `abuso_de_cuenta`, variante): N intentos fallidos de `su`/login de una
  cuenta hasta que se marca el bloqueo; línea `program_name=ossec-lockout` + regla, mapeada a
  `abuso_de_cuenta` → FORZAR_CAMBIO_PASS.
- Los ataques de servicio (frente 3) entran en el catálogo del menú a medida y en el pool del soak.

## Frente 3 — Un ataque por servicio, con su regla

Cada servicio recibe un ataque con firma; su regla de Wazuh lo mapea a una familia **existente**. Tabla
propuesta (el builder/usuario confirma el mapeo):

Reparto decidido (25/11): **SWIFT y HSM se CONTIENEN** (acceso externo no autorizado al servicio crítico →
bloquear la IP; necesitan decoder propio que saque el `srcip`); **Oracle, middleware y ATM se ENRUTAN** a
appsec (son exploits de aplicación; basta `program_name`, sin IP en la alerta). Web y API siguen como hoy.

| Servicio (puerto) | Ataque | Señal (log) | Decoder srcip | Familia MDR | Respuesta |
|---|---|---|---|---|---|
| web-banking 443/80 | exploits web (ya hay 4) | web-accesslog | (ya) | explotacion_conocida | enrutada a appsec |
| api-movil 443 | abuso de API (ruta/token) | web-accesslog | (ya) | explotacion_conocida | enrutada |
| atm 8080 | exploit web contra el cajero | web-accesslog | (ya) | explotacion_conocida | enrutada |
| middleware 8443 | SSRF / deserialización | web-accesslog | (ya) | explotacion_conocida | enrutada |
| core-db 1521 | SQL injection / TNS probe | `ossec-db` (grupo `attack`) | no (sin IP) | explotacion_conocida | enrutada |
| **swift-alliance 48002** | **sondeo no autorizado de la pasarela** | `ossec-swift` (grupo `recon`) | **sí (nuevo)** | **reconocimiento** | **BLOQUEAR_IP** |
| **hsm 9000** | **acceso no autorizado al módulo** | `ossec-hsm` (grupo `recon`) | **sí (nuevo)** | **reconocimiento** | **BLOQUEAR_IP** |

`servicio_expuesto` solo lo alcanza hoy el grupo telnet en `adaptador_wazuh.familia_de`, y el motor no se
toca; por eso los dos contenidos van a **reconocimiento** (sondeo no autorizado de un servicio crítico
desde fuera → BLOQUEAR_IP), con su decoder para el `srcip`.

Además, recon y fuerza bruta (SSH) se lanzan contra TODOS los nodos (contención real), así que cada equipo
tiene al menos un ataque que el MDR bloquea, con o sin su ataque de servicio.

- Además, **todo** nodo acepta fuerza bruta y recon por SSH (contención real, BLOQUEAR_IP), que ya existen
  y se extienden a todos los objetivos.
- Las reglas nuevas (`ossec-db`, `ossec-swift`, `ossec-hsm`, `ossec-lockout`) siguen el patrón de las
  100700/100800: `program_name` + grupo; el reenviador inyecta la línea. Decisión abierta para el builder:
  si alguna conviene mapearla a `servicio_expuesto` (bloqueo de IP) en vez de `explotacion_conocida`
  (enrutada), para que no todo sea «enrutada».

## Decisiones tras la revisión (25/11)

- **Lateral y cadena no son casos de un paso ni entran en la regresión** (`pruebas.evaluar`, que exige
  `deshacer` y `CLAVES_VIVO`). Son flujos de demo/en-vivo: subcomandos (`banco.sh atacar lateral|cadena`) y
  opciones de menú, con su propio runner de varios pasos. El **lateral** sí puede entrar en el pool del soak
  como ítem compuesto (comprometer + atacar); la **cadena** es un guión aparte, no un ítem del pool. Así el
  menú, `auto`, `continuo` y `lab/banco/tests` siguen funcionando sin cambios de contrato.
- **El «espera del MDR» de la consola no se inventa: se ancla al motor.** La tabla familia→respuesta vive en
  el lab (para no importar el motor), pero una prueba la contrasta contra `prototipo/familias.yml` +
  catalogo, de modo que si el motor cambia una respuesta, la prueba falla (no deriva en silencio).
- **Ataques de servicio no-web y el origen:** depende de la decisión del usuario (ver abajo). Si un ataque de
  servicio se **contiene** (bloqueo de IP), su regla necesita un **decoder propio** que saque el `srcip` del
  atacante (como `banco-ids-c2`); si se **enruta** a appsec, basta casar `program_name` (como la 100800), sin
  IP en la alerta.

## Validación

- `lab/banco/tests`: pruebas nuevas por pieza (consola pura, catálogo de casos, campañas lateral/cadena,
  el pool del soak incluye los nuevos) con un ejecutor y un `escribir` falsos; sin Docker.
- En vivo en el banco (con permiso del usuario, exige su MDR): cada ataque de servicio dispara su regla en
  Wazuh y el MDR lo clasifica; el lateral y la cadena se ven en la consola del MDR.
- `README.md` del banco y `RUNBOOK` al día; CHANGELOG.

## Lo que se deja a quien lo construya

Nombres de funciones, el formato exacto de cada línea (siguiendo los ejemplos), el mapeo final de cada
servicio a su familia (de la tabla, confirmando los dudosos), y los payloads concretos de cada firma.

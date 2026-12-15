# Diseño: correlación ampliada del MDR (cadena del origen, movimiento lateral y campañas /24)

Estado: propuesto el 25/11/2026; revisado por un lector independiente y con sus preguntas resueltas (ver «Decisiones tomadas»). Mockups aprobados:
`.superpowers/brainstorm/976338-1795620127/content/correlacion-pantallas-v2.html`.

## Por qué

Hoy el MDR decide cada ataque por separado. Lo vimos en el banco el 24/11:

- El mismo atacante hizo reconocimiento, fuerza bruta y entró, pero cada fase se decidió sin saber de
  las otras.
- taquilla (un equipo propio) atacó a web-banking; el MDR lo trató como un ataque interno más, aunque
  podía saber que taquilla había sido comprometido antes.
- Siete IPs de 198.51.100.0/24 atacaron en minutos y se bloquearon una a una.

El SIEM correlaciona algo (fuerza bruta → login), pero no lo que solo ve el MDR: qué decidió antes, qué
equipo quedó comprometido y qué orígenes van juntos. El 24/11 se hizo el primer caso (login correcto tras
fuerza bruta, `motor/correlacion.py`). Este diseño amplía la misma idea.

## Objetivos

1. **Cadena del origen.** Reconocer las fases de un mismo origen y endurecer la respuesta cuando avanza.
2. **Equipo comprometido y movimiento lateral.** Marcar el equipo víctima de una intrusión y, si después
   ataca a otro, proponer aislarlo a él.
3. **Campaña /24.** Si muchas IPs de una misma red externa atacan a la vez, proponer al analista bloquear
   la red entera.

## No objetivos y anti-objetivos

- **No mover las cifras canónicas.** La evaluación por lotes no pasa por la correlación (como el 24/11).
- **No relajar nunca.** La correlación solo sube prioridad, pide analista o propone una contención más
  amplia. Nunca convierte en automática algo que la política retiene, ni baja una prioridad.
- **No frenar una contención urgente.** Cortar la sesión de un intruso no espera a nadie si la política lo
  permite: la correlación avisa y prioriza, no retiene (decisión del usuario, 25/11).
- **No cambiar las vistas más de lo necesario** (criterio del usuario, 25/11): nada de etiquetas nuevas
  en las listas, filtros nuevos ni cifras nuevas arriba. Solo bloques en los detalles y el estado del
  mapa. Ver «Consola».
- **Nunca bloquear una red sin analista**, ni redes internas, de gestión o de terceros de confianza.
- **No** identidades más allá de la IP ni correlación entre clientes.

## Enfoques considerados

- **A — El daemon anota la alerta y el motor endurece (elegido).** El daemon guarda el estado (fases por
  origen, equipos comprometidos, IPs por /24) y añade campos a la alerta; el motor, puro, reacciona a
  esos campos. Es el patrón del 24/11. Funciona en vivo y deja la evaluación intacta.
- **B — Solo informar** (como el «análisis ampliado»). Sin riesgo, pero no cambia prioridad ni acción, que
  es lo que enseñan los mockups.
- **C — Historial dentro del motor, como opción de la política.** Afectaría a la evaluación y obligaría a
  medir otra vez las cifras canónicas.

Elegido A por el usuario el 25/11.

## Mecanismo común

- **Estado en el daemon** (`servicio/stream`): un correlador por idea, clases puras en
  `motor/correlacion.py` (junto a `LoginTrasFuerzaBruta`), instanciadas en `stream.ejecutar` y llamadas en
  `_al_llegar` (cada alerta, antes de agrupar y suprimir) y al cerrarse cada decisión.
- **Reinicio:** el estado se reconstruye desde la traza al arrancar (como `MemoriaDecisiones.desde_traza`).
  Sin traza íntegra, se empieza vacío (fail-closed: perder correlación no relaja nada).
- **Campos nuevos en la alerta** (solo si aplican; el resto del esquema no cambia): `cadena`, `compromiso`,
  `campana`. Pasan a la decisión igual que `correlacion` (`traza.construir`, solo si existen) y la
  justificación termina con una frase que lo dice.
- **Endurecer en el motor** (`motor/triaje.procesar`, después del filtro del perfil): una función pura que
  recibe la decisión y la alerta y solo puede subir `prioridad`, poner `requiere_humano` o cambiar la
  acción a una contención más amplia (lateral). Una prueba comprueba que nunca baja nada.
- **Interruptores:** `TRIAJE_CORRELACION_CADENA`, `TRIAJE_CORRELACION_LATERAL`, `TRIAJE_CORRELACION_RED`;
  encendidos por defecto, `=0` apaga (como `TRIAJE_CORRELACION_LOGIN`).
- **Ventana:** 24 h para cadena y compromiso; 10 min para campañas. Constantes en el módulo.

## Parte 1 — Cadena del origen (rama `feat/correlacion-cadena`)

- **Qué guarda:** por IP de origen, las familias vistas en 24 h con su hora y su decisión (incluidas las
  repeticiones suprimidas).
- **Reglas** (solo con origen externo o interno; nunca la IP de gestión):
  - reconocimiento → fuerza bruta (acceso_credenciales): prioridad +1 (tope 4).
  - fuerza bruta → acceso_consumado: prioridad 4 y «fase avanzada: el atacante ya entró». **No retiene**:
    si la política permite cortar la sesión sola, se corta (decisión del usuario, 25/11). El análisis de
    lo que hizo dentro lo cubre la parte 2 (el equipo queda comprometido).
- **Decisión:** campo `cadena` = `{fases: [{familia, hora, id_decision, desenlace}], fase_avanzada,
  prioridad_antes}`.
- **Consola:** Aprobaciones, bloque «Cadena de este origen» en el detalle (mockup 1, sin etiquetas en la
  lista ni filtro ni cifra). Decisiones, una frase en el paso «Clasificación» y una línea «Cadena: …» en
  el bloque «Origen», encima de «Lo que ya pasó con este origen» (mockup de Decisiones v2).

## Parte 2 — Equipo comprometido y movimiento lateral (rama `feat/movimiento-lateral`)

- **Comprometido:** un equipo del perfil que es activo de una decisión de clase `vp_acceso_consumado`,
  `vp_malware` o `vp_integridad`, desde la hora de esa decisión (también si espera a un analista), durante
  24 h, esté contenido o no. **Deja de contar** si el analista la reclasifica como falso positivo. Si la
  rechaza o revierte la contención, sigue contando: no aislarlo no significa que esté limpio. El
  correlador escucha esos veredictos, y la reconstrucción desde la traza los lee.
- **Lateral:** una alerta cuyo origen es la IP de un equipo comprometido (por el perfil, como
  `actores.quien_es`) contra otro equipo.
- **Respuesta:** prioridad 4, con analista (AISLAR_NODO es `nunca_automatica`), y la acción propuesta pasa
  a **AISLAR_NODO del equipo comprometido**. La decisión lateral tiene como `activo` el **equipo
  comprometido** (taquilla), así que la fila se lee «taquilla · Fuerza bruta → AISLAR_NODO» sin etiquetas
  nuevas, y Red, supresión, revertir y cifras apuntan al equipo correcto. El equipo atacado va en
  `compromiso.atacado` y se enseña en el detalle.
- **Alternativa en la aprobación:** «Solo bloquear su IP» ejecuta la acción original en el equipo
  atacado (la que habría propuesto el motor sin la correlación). Cuenta como **aprobación** en las cifras;
  la traza anota la acción elegida (`accion_elegida`). La tarjeta mantiene «Reclasificar». Rechazar no
  ejecuta nada.
- **Decisión:** campo `compromiso` = `{equipo, atacado, desde, por: {clase, id_decision, contenida},
  accion_original}`.
- **Consola:** Aprobaciones, bloque «Por qué es lateral» y el «Si apruebas» del aislamiento, con el botón de
  la alternativa (mockup 2). Red: estado nuevo de nodo «comprometido» (violeta, «comprometido desde
  HH:MM»), la flecha discontinua «lateral · HH:MM» hacia el atacado y, en la ficha, «Por qué está
  comprometido» con un botón a la aprobación. El estado sale de la traza en `tablero.estado_red`.

## Parte 3 — Campaña /24 y BLOQUEAR_RED (rama `feat/bloquear-red`)

- **Cuándo:** al menos 5 IPs distintas de la misma /24 en 10 min, todas externas, contando solo alertas de
  familias que el MDR contiene (nivel `actuar`): ni plataforma, ni no soportadas. Nunca si la /24 contiene
  una red interna, la IP de gestión, un tercero de confianza, un origen legítimo o una IP del perfil.
- **Cómo se propone:** el daemon emite una alerta sintética de familia nueva `campana_red` (clase
  `vp_campana_red`, nivel `actuar`) con `campana = {red, ips, primera, ultima, equipos}`. Una por red cada
  24 h. Pasa por el motor como cualquier otra.
- **Acción nueva `BLOQUEAR_RED`:** `iptables -A FORWARD -s {red} -j DROP`, reversión y verificación como
  BLOQUEAR_IP_FIREWALL; `nunca_automatica`, impacto `alcanza_servicio`; se ejecuta en el cortafuegos
  perimetral de borde (el que no tiene gateway). Tipo de parámetro nuevo `red` (CIDR IPv4 de /24 a /32)
  en el envoltorio. Se añade al papel «cortafuegos».
- **Las IPs sueltas ya bloqueadas se dejan** (no se quitan al bloquear la red): deshacer la red no debe
  desproteger.
- **Aprovisionamiento:** el envoltorio cambia, así que cada cortafuegos de borde tiene que volver a ejecutar
  su paquete de alta. Conectividad ya avisa de la deriva.
- **Consola:** Incidentes, bloque «Propuesta del MDR» en el detalle de la campaña con las comprobaciones y
  el botón «Revisar en Aprobaciones» (mockup 3). Aprobaciones, la tarjeta normal de BLOQUEAR_RED con su
  «Si apruebas». Contenciones activas, una fila para la red.

## Validación

- Pruebas por parte (motor puro, daemon de punta a punta, visor) y la prueba de que el endurecimiento
  nunca relaja.
- Las suites de evaluación, dataset y banco sin cambios en las cifras.
- En vivo en el banco por parte: una cadena con `banco.sh atacar` (reconocimiento, fuerza bruta, acceso);
  malware en taquilla y luego fuerza bruta desde taquilla; una tanda continua con IPs rotadas de
  198.51.100.0/24.
- Manuales y CHANGELOG en cada rama.

## Decisiones tomadas (revisión del 25/11)

| Pregunta | Decisión | Quién |
|---|---|---|
| ¿La cadena retiene el corte de la sesión de un intruso? | No: corta si la política lo permite; sube prioridad y avisa | usuario |
| ¿Cuándo cuenta un equipo como comprometido? | Desde la decisión, también pendiente; deja de contar solo si se reclasifica como falso positivo | propuesta |
| ¿Qué `activo` lleva la decisión lateral? | El equipo comprometido; el atacado, en `compromiso.atacado` | propuesta |
| ¿Cómo cuenta «Solo bloquear su IP»? | Como aprobación, con `accion_elegida` en la traza | propuesta |
| ¿Qué alertas cuentan para la campaña? | Solo familias de nivel `actuar` | propuesta |
| Mockups que contradicen esto | Mandan este documento: sin «espera a un analista» en la cadena y sin «sustituye a las 7 reglas» en la /24 | propuesta |

### Cómo quedó la Parte 2 (14/12)

La Parte 2 entró en `main` por otro camino: la nota del 08/12 (`MEJORAS-FUTURAS.md` §1) y el plan
[`plan-compromisos-post-explotacion.md`](plan-compromisos-post-explotacion.md), con sus decisiones D1–D9.
Diferencias con lo de arriba:

| Aquí (25/11) | En `main` (14/12) | Por qué |
|---|---|---|
| Comprometido 24 h y deja de contar solo | Ciclo de vida con cierre manual (`falso_positivo`, `erradicado` + vigilancia 24–72 h, `reconstruido`); nunca caduca solo | La nota del 08/12: silencio no es limpieza |
| Clases que marcan: acceso consumado, malware, integridad | Las cinco de la nota (más abuso de cuenta y exfiltración) | D4 |
| Reclasificar como FP desmarca; rechazar no | Igual, si era la única señal y nadie lo marcó a mano | D2 |
| Lateral desde un equipo del perfil | Solo desde un `activo_interno` (nunca un dispositivo de red) | D3 |
| No retener (no-objetivo) | Igual: avisa («valorar AISLAR_NODO») y sube prioridad, no retiene | D1 |
| **Respuesta lateral: AISLAR_NODO del origen, `compromiso.atacado`, «Solo bloquear su IP» con `accion_elegida`** | **Hecha** (15/12): ver [`diseno-respuesta-lateral.md`](diseno-respuesta-lateral.md) | D8 |
| Red: nodo «comprometido» y flecha lateral | Anillo y ficha con el ciclo de vida; sin flecha lateral | — |

## Lo que se deja a quien lo construya

Nombres de funciones y de clases, la forma exacta de reconstruir el estado desde la traza, cómo se pinta la
flecha lateral en `MapaRed`, y los textos finales (siguiendo los mockups).

# Diseño — Respuesta lateral: aislar el equipo interno que ataca (D8)

> Fecha: 15/12/2026. Estado: borrador para aprobación. Continúa la Parte 2 de
> [`diseno-correlacion-ampliada.md`](diseno-correlacion-ampliada.md) y la decisión D8 de
> [`plan-compromisos-post-explotacion.md`](plan-compromisos-post-explotacion.md), que la dejó fuera
> por requerir cambios en el lazo de aprobación.

## 1. Intención

Cuando un equipo interno del cliente ataca a otro (por ejemplo, taquilla hace fuerza bruta contra
web-banking), ese equipo atacante está, con toda probabilidad, comprometido. Hoy el MDR propone
bloquear la IP de taquilla en web-banking. Eso solo protege a la víctima de esta alerta y deja al
equipo comprometido libre para atacar a los demás. La respuesta proporcionada es **aislar el
equipo atacante** (AISLAR_NODO, cuarentena en su cortafuegos de borde). Bloquear su IP en la víctima
queda como alternativa para el analista.

**Por qué ahora:** el seguimiento de equipos comprometidos (D1–D7) ya está en `main` y marca el
origen de un ataque lateral (señal K1). Hoy esa tarjeta solo dice «valorar AISLAR_NODO» como texto,
y el analista no puede aprobar el aislamiento desde la propia tarjeta. Esto cierra ese hueco.

## 2. Lo que hay hoy (comprobado el 15/12)

- **Detección:** `servicio/compromisos.detectar_disparadores` marca como `posiblemente_comprometido`
  el origen de toda alerta `vp_*` cuyo `origen_ip` es un `activo_interno` del perfil distinto del
  activo atacado (K1). La marca se aplica **después** de la decisión.
- **Decisión:** el motor propone la acción de la clase sobre el origen (BLOQUEAR_IP en la víctima,
  MATAR_CONEXION, etc.). Un actor `activo_interno` queda retenido para un humano
  (`perfil._aplicar_actor`). En la demo, la tarjeta BCO-20261215-0010 (taquilla → web-banking) salió
  así: filtro «veta», prioridad 4, aviso «valorar AISLAR_NODO».
- **AISLAR_NODO:** `iptables -A FORWARD -s {ip_nodo} ! -d {ip_gestion} -j DROP` en el cortafuegos de
  borde del host (`perfil.ejecutor_aislamiento`). Es `nunca_automatica` en el catálogo. Hoy lo usan
  la FIM y el malware sobre el **propio activo** de la decisión. `orden.construir`, el filtro y el lazo
  resuelven el host a aislar con `decision["activo"]`. La orden lleva:
  - `nodo_objetivo` = el host aislado;
  - `nodo_ip` = la IP del cortafuegos que ejecuta;
  - `params` = `{ip_nodo, ip_gestion}`.

  La contención resultante tiene `nodo` = el host aislado (de él tiran `revertir.py` y
  `expiracion.py`) y `objetivo` vacío, porque `contenciones.py` solo lo deriva de
  `params.ip/usuario/servicio/puerto`.
- **Acciones sobre el origen:** `orden._ACCIONES_SOBRE_ORIGEN = {BLOQUEAR_IP, MATAR_CONEXION}`. El
  conjunto de acciones sobre nodo está en tres sitios (`orden._ACCIONES_SOBRE_NODO`,
  `impacto.ACCIONES_SOBRE_NODO` y el filtro), que deben seguir en sintonía.
- **Evaluación:** 84 de las 417 decisiones canónicas tienen origen en un `activo_interno` distinto del
  atacado (casi todas `puesto` → `objetivo-vuln`). Hoy todas proponen BLOQUEAR_IP y ya esperan a un
  humano. *Corregido tras construirlo (15/12):* de esas 84, 69 llevan el bloque `lateral` y **ninguna**
  es aislable, porque `puesto` no tiene cortafuegos de borde en la `topologia` del perfil canónico; por
  eso todas se quedan en BLOQUEAR_IP (el filtro falla seguro).

## 3. Objetivos, no objetivos y antiobjetivos

**Objetivos**
1. Si una alerta de amenaza viene de un `activo_interno` contra **otro** equipo interno del perfil,
   el motor propone AISLAR_NODO **del origen**, **desde el primer ataque**. No espera a que el
   equipo figure ya como comprometido. *Decisión del usuario, 15/12.*
2. La decisión sigue **a nombre del equipo atacado**: `activo` = víctima. La fila se lee
   «web-banking · Fuerza bruta → AISLAR_NODO (taquilla)». *Decisión del usuario, 15/12 (enfoque A).*
3. En la aprobación, el analista elige entre:
   - **Aprobar:** aísla el origen.
   - **«Solo bloquear su IP»:** ejecuta la acción original en la víctima y cuenta como aprobación.
   - **Rechazar:** no ejecuta nada.
   - **Reclasificar:** igual que hoy.

   La traza anota `accion_elegida`.
4. Las cifras por equipo («Equipos más atacados», Red, supresión de repetidos) siguen contando a la
   víctima como atacada.

**No objetivos**
- Ejecutar el aislamiento sin humano: AISLAR_NODO sigue siendo `nunca_automatica`.
- Aplicarlo a ataques desde fuera, desde dispositivos de red (D3) o desde equipos no inventariados.
- La vista Incidentes (D9), la cadena /24 (Parte 3) y la flecha lateral en el mapa de Red.

**Antiobjetivos** (sería un fracaso aunque funcione)
- **Volver una respuesta más lenta o más permisiva.** Si la acción original se ejecutaba **sola**,
  sigue ejecutándose sola. D8 solo cambia la propuesta cuando la decisión ya iba a esperar a un humano
  (principio RNF-C02, «nunca más permisivo»).
- **Aislar el MDR o cortar la gestión.** Las vetos de AISLAR_NODO (IP de gestión obligatoria,
  cortafuegos de borde alcanzable) siguen valiendo. Si no se puede aislar el origen, la decisión queda
  como hoy, con la acción original.
- **Mover las métricas canónicas** P 0,931 · R 0,667 · F1 0,777 · FP 0,038 (n=417). Miden la clase y
  la escalada, no la acción. La distribución de acciones de la evaluación sí cambia y se documenta.

## 4. Enfoques considerados

| | Enfoque | A favor | En contra |
|---|---|---|---|
| **A (elegido)** | El motor propone aislar el origen. La decisión sigue a nombre de la víctima, con un bloque `lateral`. | Cambia lo mínimo. Las cifras por equipo siguen siendo ciertas. Las contenciones ya separan `activo` de `objetivo`. | Hay que enseñar a `orden`, al filtro y al lazo que el host a aislar es `lateral.origen` y no `activo`. Se desvía de la letra del diseño del 25/11. |
| B | La decisión pasa a nombre del equipo comprometido (diseño del 25/11). | Red y la reversión apuntan a taquilla sin más cambios. | Taquilla contaría como «equipo atacado» en cifras y supresión. Habría que corregirlo en varios sitios. |
| C | Dos tarjetas (bloqueo de IP de siempre + aislamiento aparte). | No toca el lazo. | Duplica el ruido y parte una decisión en dos. |

**Desviación del 25/11, registrada:** `activo` = víctima, no el equipo comprometido. El bloque se
llama `lateral` (no `compromiso`) para no chocar con el `compromiso_contexto` que ya existe.

## 5. Comportamiento

### 5.1 Cuándo es lateral (motor, puro y determinista)

Una decisión es **lateral** si se cumplen todas estas condiciones:

1. La clase es de amenaza (`vp_*`), no de descarte ni `no_soportada`.
2. `actores.quien_es(origen_ip)` es un `activo_interno` con nombre **O**, distinto del `activo`
   **V** de la alerta.
3. **V** es también un `activo_interno` del perfil. Una exfiltración vista en un sensor de borde, o
   un ataque contra un dispositivo de red, no cuenta.
4. El origen no es la IP de gestión.
5. El interruptor está encendido: `TRIAJE_CORRELACION_LATERAL` distinto de `0` (D6). El motor no lee
   el entorno: el daemon lo pasa en el perfil (p. ej. `perfil["respuesta_lateral"] = False`), y por
   defecto está encendido.

Los orígenes legítimos declarados siguen como hoy. Su ataque aparente es `fp_actividad_legitima`, que
no es amenaza. Solo si su confianza está suspendida (origen comprometido) la clase es de amenaza y
aplica D8.

### 5.2 Qué propone

- **Acción original:** la que el motor decidiría sin D8, con su filtro y su resultado.
- **D8 solo sustituye una acción sobre el origen que espera a un humano.** La acción final original
  tiene que estar en `_ACCIONES_SOBRE_ORIGEN` (BLOQUEAR_IP o MATAR_CONEXION) y tener
  `requiere_humano = true`. En cualquier otro caso la decisión es la de hoy:
  - **Acción original automática:** si el perfil permite actuar solo contra un actor interno, se
    ejecuta como hoy, y el aviso de compromiso sugiere aislar el origen. Se prueba con un perfil que lo
    permita.
  - **Sin acción:** un veto duro de la acción original (`accion_final = None`: gestión, activo
    protegido, sin IP…) **no se levanta**. Proponer el aislamiento ahí sería más permisivo
    (antiobjetivo).
  - **Acción de otra familia:** FIM y malware ya aíslan a la víctima; abuso de cuenta
    (FORZAR_CAMBIO_PASS); DoS (LIMITAR_BANDA en la víctima); exfiltración (BLOQUEAR_DESTINO). No
    cambian.
- **Cuando sustituye**, la acción propuesta pasa a AISLAR_NODO del origen **O**, evaluada **como si
  O fuera el activo de la decisión**. Valen la criticidad de O, el nivel de impacto de aislarlo y su
  cascada `depende_de` (N2), `no_cortar_gestion` y las vetos propias de AISLAR_NODO. La tarjeta
  enseña el impacto de aislar a O, no el de la víctima.
  - Si esa evaluación **veta duro** (sin IP de gestión, sin cortafuegos de borde, sin IP de O), la
    decisión queda con la acción original, como hoy, y `lateral.aislable = false` con el motivo.
  - Si no, `accion_final = AISLAR_NODO` y `requiere_humano = true` (`nunca_automatica`).
- **Prioridad:** la de hoy, más la subida +1 del origen comprometido cuando aplique. D8 no la toca.
- **Origen ya aislado:** si hay una contención viva de AISLAR_NODO sobre O, las alertas laterales
  siguientes desde O se tratan como «ya contenido» y no abren otra tarjeta de aislamiento. Antes de
  aprobar, las repeticiones se pliegan sobre la tarjeta pendiente como hoy.
  *Cómo quedó tras la revisión final (15/12):* solo se suprimen las alertas de O contra el **mismo**
  equipo atacado por la decisión que lo aisló, y solo si el aislamiento sigue verificándose. Si O ataca a
  otro equipo, la cuarentena no cubre ese camino y la alerta abre su tarjeta. Con `--agente` el daemon
  apaga D8 (`respuesta_lateral = False`): el agente solo sabe bloquear la IP.

### 5.3 Campo `lateral` en la decisión (y en la traza)

```json
"lateral": {
  "origen": "taquilla",            // nombre del activo_interno atacante
  "origen_ip": "10.200.0.10",
  "atacado": "web-banking",        // = activo de la decisión
  "accion_original": "BLOQUEAR_IP",            // o MATAR_CONEXION
  "params_original": {"ip": "10.200.0.10"},   // lo que ejecutaría la alternativa
  "nodo_original": "web-banking",
  "aislable": true,
  "motivo_no_aislable": null,
  "ejecutor": "fw-core"            // cortafuegos de borde que aislaría al origen
}
```

Sin `lateral`, la decisión es idéntica a la de hoy. El campo entra en la traza encadenada como el
resto de la decisión.

### 5.4 Construcción de la orden

Para AISLAR_NODO, `orden.construir` toma el host a aislar de `lateral.origen` cuando existe, y de
`activo` en otro caso (FIM y malware, como hoy). El resto de acciones no cambia. El mismo criterio
aplica donde el filtro y `impacto` resuelven el host de una acción sobre nodo
(`perfil._filtrar...`/`ejecutor_aislamiento`, `impacto.ACCIONES_SOBRE_NODO`).

### 5.5 Lazo de aprobación

> **Cómo quedó (15/12):** la alternativa no es un campo `"alternativa"` de `/api/aprobar` (con 400), sino
> una **cuarta opción del menú** de la tarjeta lateral. Las `lineas` traen «4) solo bloquear su IP — en
> <atacado>» (o «solo cortar su conexión — en <atacado>») y el visor la envía como respuesta `"4"` al
> mismo endpoint. Solo se ofrece cuando `lateral.aislable` es verdadero; un «4» en una tarjeta sin
> alternativa da 409. Sustituye al campo que describe el texto siguiente.

- **`/api/aprobar`** acepta un campo opcional `"alternativa": "accion_original"`. Solo vale si la
  decisión pendiente tiene `lateral` con `accion_original`. Si no, responde 400 sin tocar nada.
  `lazo.aplicar_veredicto` recibe hoy solo el veredicto, así que el parámetro se pasa de `tablero` al
  lazo. El botón dice «Solo bloquear su IP en web-banking» (BLOQUEAR_IP) o «Solo cortar su conexión en
  web-banking» (MATAR_CONEXION).
- **Con alternativa,** el lazo ejecuta la acción original (`accion_original` / `params_original` /
  `nodo_original`) con su ejecución, verificación y escalada de siempre. La contención resultante es
  la de un bloqueo de IP normal, revertible como siempre. El veredicto es `aprobar` y la traza lleva
  `accion_elegida: "BLOQUEAR_IP"` (o la que fuera).
- **Sin alternativa,** aprobar aísla el origen. `accion_elegida` = `AISLAR_NODO`. La orden y la
  contención tienen **la misma forma que el AISLAR_NODO de la FIM hoy**, con el origen como host:
  - `nodo_objetivo` / `nodo` = taquilla;
  - `nodo_ip` = la IP del cortafuegos que la aísla;
  - `params.ip_nodo` = la IP de taquilla.

  La decisión, y con ella la contención listada, sigue con `activo` = web-banking. Se puede tocar
  `contenciones.py` para que el `objetivo` de un AISLAR_NODO enseñe `ip_nodo` (hoy sale vacío). Eso
  vale para la FIM también.
- **Rechazar** no ejecuta nada. **Reclasificar** como hoy.
- **Cifras:** las dos variantes cuentan como aprobación (diseño del 25/11). «Equipos más atacados» y
  las cifras por equipo cuentan la decisión en la víctima (`activo`).
- **Reversión y expiración** tiran de `nodo` y de la orden guardada, como con la FIM, así que no
  necesitan saber que hubo correlación. Si alguna lectura de la contención asume que `nodo` es el
  `activo` de la decisión, se corrige.
- **Kill switch / pausa:** sin cambios. Todo sigue esperando aprobación.

### 5.6 Consola (Aprobaciones)

En el detalle de una tarjeta con `lateral`:

```
┌ Por qué es lateral ────────────────────────────────────────────┐
│ taquilla (10.200.0.10), equipo interno, atacó a web-banking.   │
│ Un equipo interno que ataca a otro está probablemente          │
│ comprometido: aislarlo frena el ataque en su origen.           │
├ Si apruebas ───────────────────────────────────────────────────┤
│ Se aísla taquilla en fw-core (deja pasar solo al MDR).         │
│ [ Aprobar: aislar taquilla ]  [ Solo bloquear su IP en         │
│                                 web-banking ]  [ Rechazar ]    │
└────────────────────────────────────────────────────────────────┘
```

- Sin etiquetas nuevas en la lista (D7). La fila lleva la acción, como siempre:
  «web-banking · Fuerza bruta → AISLAR_NODO».
- Si `aislable` es falso, el bloque explica por qué no se puede aislar y la tarjeta es la de hoy.
- Decisiones: una frase en «Respuesta» («propuso aislar el origen interno taquilla; el analista
  eligió …»).

### 5.7 Justificación

El texto que escribe el justificador (plantilla o LLM) menciona que el origen es un equipo interno y
que se propone aislarlo. Cambia el texto, así que sube `VERSION_JUSTIFICADOR` (llm-9 → llm-10,
llm-9e → llm-10e), por la regla del propio módulo.

## 6. Restricciones

- Python stdlib + PyYAML. Visor React/TS existente. Sin dependencias nuevas.
- Capas: la regla vive en `motor` (puro). El lazo y la API en `servicio`. Construcción de la orden en
  `motor/orden.py`. `test_arquitectura` no admite excepciones nuevas.
- Reproducible: misma alerta + mismo perfil ⇒ misma decisión.
- Fallar seguro: cualquier duda (sin IP, sin ejecutor, sin gestión) deja la decisión como hoy.
- Métricas canónicas intactas. Suites de evaluación, dataset y banco en verde. Ninguna acción de las
  decisiones de evaluación cambia (69 con `lateral`, 0 aislables), así que la tabla de la campaña no se mueve.
- Commits en español con la línea `Co-Authored-By`. Sin push sin permiso del usuario.

## 7. Validación

- **Motor:** lateral sí y no, en todas las condiciones de §5.1. La acción original automática no se
  toca. Si no es aislable, la decisión se queda como hoy. Determinismo. Interruptor apagado.
- **Orden y lazo:** aprobar aísla el origen en su ejecutor, y «Solo bloquear su IP» ejecuta la
  original en la víctima. La opción 4 sobre una tarjeta sin alternativa da 409. La reversión de cada
  una funciona. `accion_elegida` queda en la traza. La reconstrucción tras reinicio conserva `lateral`.
- **Visor:** la tarjeta con y sin `lateral` y con `aislable: false`. Los botones llaman a la API con
  el cuerpo correcto.
- **Evaluación:** `campana --sin-llm` da las cifras canónicas. Con el predicado completo de §5.1–5.2,
  **no cambia de acción ninguna** decisión de evaluación (comprobado el 15/12 tras construirlo): 69
  decisiones llevan `lateral`, ninguna con `aislable: true` (`puesto` no tiene cortafuegos de borde en la
  `topologia`), y todas siguen en BLOQUEAR_IP con humano. La sustitución la ejercen las pruebas del motor
  y del lazo y la prueba en vivo.
  Si una prueba o una tabla de la evaluación guarda la acción de esas alertas, se actualiza y se
  documenta. Los informes de resultados históricos (`evaluacion/resultados/*`) no se reescriben.
  La subida de versión del justificador no invalida nada guardado: los informes con llm-8/llm-9
  quedan como registro.
- **En vivo en el banco** (srv-mdr): `banco.sh atacar lateral taquilla web-banking` produce la tarjeta
  «→ AISLAR_NODO (taquilla)».
  - Aprobar aísla taquilla en su cortafuegos (regla FORWARD verificada) y se revierte.
  - Repetir con «Solo bloquear su IP» bloquea en web-banking y se revierte.

## 8. Decisiones tomadas en la revisión del diseño (15/12, propuesta de Claude)

| Pregunta | Decisión |
|---|---|
| ¿Qué acciones sustituye D8? | Solo BLOQUEAR_IP / MATAR_CONEXION sobre el origen que esperan a un humano. Las demás familias no cambian. |
| ¿Levanta un veto duro de la acción original? | No (antiobjetivo «nunca más permisivo»). |
| ¿Con qué datos se filtra el aislamiento? | Los del origen como si fuera el activo: criticidad, impacto, cascada, gestión. |
| ¿Forma de la orden y de la contención? | La del AISLAR_NODO de la FIM, con el origen como host; `activo` de la decisión = víctima. |
| ¿Repeticiones tras aislar? | «Ya contenido»: no se abre otra tarjeta. |
| ¿Pruebas o tablas de evaluación que guarden la acción? | Se actualizan y se documentan. Los informes históricos no se tocan. |

## 9. Lo que se deja a quien lo construya

- Los nombres de funciones y la forma exacta de pasar el interruptor del daemon al motor.
- Dónde se calcula exactamente la acción original antes de sustituirla.
- Los textos finales de la consola, siguiendo el esquema de §5.6.
- Cómo se ve la alternativa en la vista Decisiones.

# Respuesta lateral (D8) — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cuando un equipo interno ataca a otro, el motor propone aislar el origen (AISLAR_NODO) con la
decisión a nombre del atacado, y el analista puede aprobar el aislamiento o «Solo bloquear su IP».

**Architecture:** La regla vive en un módulo nuevo del motor (`motor/lateral.py`, puro). `triaje.procesar`
la aplica después del filtro y antes de justificar, y la decisión lleva un bloque `lateral`.
`orden.construir` toma de `lateral.origen` el host que aísla. El lazo aprende una cuarta opción del
menú («la acción original»), que llega del visor como `respuesta: "4"`.

**Tech Stack:** Python 3 stdlib + PyYAML (`unittest`), visor React/TS (vitest, tsc).

**Spec:** [`diseno-respuesta-lateral.md`](diseno-respuesta-lateral.md) (aprobado el 15/12/2026).

## Global Constraints

- **Cuándo y qué:** desde el primer ataque. La decisión va a nombre del atacado (`activo` = víctima).
  Solo sustituye BLOQUEAR_IP / MATAR_CONEXION (`orden._ACCIONES_SOBRE_ORIGEN`) que ya tienen
  `requiere_humano = true`. Un veto duro (`accion_final = None`) no se levanta. Una acción automática
  no se toca.
- **Cómo se evalúa el aislamiento:** como si el origen fuera el activo (su criticidad, impacto,
  cascada, gestión y las vetos de AISLAR_NODO). Si el filtro lo veta duro, la decisión queda como hoy
  con `lateral.aislable = false`.
- **Interruptor:** `TRIAJE_CORRELACION_LATERAL=0` lo apaga. El motor no lee el entorno: el daemon pone
  `perfil["respuesta_lateral"] = False`. Ausente la clave ⇒ encendido.
- **Métricas canónicas intactas:** P 0,931 · R 0,667 · F1 0,777 · FP 0,038, n=417. Cambian de acción 84
  decisiones de evaluación. Los informes históricos de `evaluacion/resultados/` no se reescriben.
- **Capas:** `test_arquitectura` sin excepciones nuevas (motor puro; servicio puede importar de motor).
- **Fallar seguro:** cualquier dato que falte deja la decisión como hoy.
- **Suites,** desde la raíz con `PYTHONPATH=.:backend`. La línea base es la de hoy, 15/12:
  - backend: `python3 -m unittest discover -s backend/tests` (1941 OK, 8 skipped);
  - evaluación: `python3 -m unittest discover -s evaluacion/tests` (73);
  - banco: `python3 -m unittest discover -s lab/banco/tests` (221);
  - visor: `cd frontend && npx vitest run` (624) y `npx tsc --noEmit`;
  - canónicas: `PYTHONPATH=.:backend python3 -m evaluacion.campana --sin-llm` (borrar después el
    `evaluacion/resultados/campana-<fecha>.json` que escribe).
- **Commits** en español, mensaje en un fichero y `git commit -F`, terminados en
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Sin push. Nunca `git add -A` (hay un
  `exportacion-neon-4.md` sin seguimiento que no se commitea).

## Review Focus

1. **Origen que no es un equipo interno** (la IP de gestión, un dispositivo de red, un externo, un
   interno no inventariado): sin `lateral`; la decisión es la de hoy. Prueba en la tarea 1.
2. **Víctima que no es un `activo_interno`** (una exfiltración vista en un sensor de borde, un ataque a
   un cortafuegos): sin `lateral`. Prueba en la tarea 1.
3. **`respuesta: "4"` en una tarjeta sin `lateral`:** no se ejecuta nada y no se interpreta como
   rechazo. Hoy cualquier respuesta desconocida es «rechazar». La API responde 409. Prueba en la
   tarea 3.
4. **Reinicio con una tarjeta lateral pendiente:** al restaurarla desde la traza conserva `lateral` y
   la opción 4. Prueba en la tarea 3.
5. **Origen ya aislado:** con una contención viva de AISLAR_NODO sobre el origen, otra alerta lateral
   suya no abre una tarjeta nueva de aislamiento. Prueba en la tarea 3.

---

### Task 1: La regla lateral en el motor

**Files:**
- Create: `backend/mdr/motor/lateral.py`
- Modify: `backend/mdr/motor/triaje.py` (`procesar`), `backend/mdr/servicio/traza.py` (`construir`)
- Test: `backend/tests/test_lateral.py`

**Interfaces:**
- Produces:
  - `lateral.detectar(alerta: dict, clase: str, perfil: dict) -> dict | None`. Devuelve
    `{"origen": str, "origen_ip": str, "atacado": str}` si se cumplen las condiciones 1–5 de §5.1 del
    diseño, o `None`. Usa `actores.quien_es`: el origen debe ser un `activo_interno` con nombre y
    distinto de `alerta["activo"]`; la víctima debe ser un `activo_interno` del perfil
    (`quien_es(actores.ip_de(perfil, activo))` con su mismo nombre). Excluye la IP de gestión y las
    clases que no empiezan por `vp_`. Con `perfil.get("respuesta_lateral") is False` devuelve `None`.
  - `lateral.aplicar(alerta, clase, confianza, accion, params, filtro, perfil, catalogo, hallazgos) -> tuple[str|None, dict|None, dict, dict|None]`.
    Devuelve `(accion, params, filtro, lateral)`. Sin lateral, o si no se cumple la regla de
    sustitución de §5.2, devuelve lo que recibió y `lateral` es `None` o lleva `aislable`. Cuando
    sustituye, devuelve `("AISLAR_NODO", {}, filtro_aislar, lateral)`. `filtro_aislar` sale de
    `perfil.filtrar(perfil, "AISLAR_NODO", {}, catalogo, origen, None, confianza, hallazgos=hallazgos)`.
    El dict `lateral` tiene las claves de §5.3:
    - `origen`, `origen_ip`, `atacado`;
    - `accion_original`, `params_original`, `nodo_original` (= el atacado);
    - `aislable`, `motivo_no_aislable`;
    - `ejecutor` = `perfil.ejecutor_aislamiento(perfil, origen)[0]`.
  - La decisión de la traza lleva la clave `lateral` cuando el bloque no es `None`.

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_lateral.py`. Usa un perfil mínimo en
  el propio test: dos `activos` internos, `taquilla` 10.200.0.10 y `web-banking` 10.10.0.10; una
  `topologia` con `fw-core` (`rol: firewall_perimetral`) como gateway de los dos; `ip_gestion`
  10.100.0.10; `continuidad` con el actor interno en `humano_siempre`. Pruebas:
  - `test_interno_contra_interno_es_lateral`: `detectar({"origen_ip":"10.200.0.10","activo":"web-banking"}, "vp_intento_acceso", p)` == `{"origen":"taquilla","origen_ip":"10.200.0.10","atacado":"web-banking"}`.
  - `test_no_es_lateral_desde_fuera_gestion_o_no_inventariado`: `None` para los orígenes
    198.51.100.10, 10.100.0.10 (gestión) y 10.200.0.99 (sin inventariar).
  - `test_no_es_lateral_si_la_victima_no_es_interna`: activo `fw-core` ⇒ `None`.
  - `test_no_es_lateral_en_clase_sin_amenaza`: `fp_actividad_legitima` y `no_soportada` ⇒ `None`.
  - `test_interruptor_apagado`: `{**p, "respuesta_lateral": False}` ⇒ `None`.
  - `test_sustituye_bloqueo_retenido_por_aislar_el_origen`: llama a
    `triaje.procesar(alerta, [], p, "t", catalogo, "ID-1", "2026-12-15T10:00:00Z")` con
    `familia: acceso_credenciales` y `regla_id: 5760`, y el catálogo real
    (`mdr.accion.catalogo.cargar_catalogo("backend/mdr/catalogo.yml")`). Comprueba:
    - `accion_final == "AISLAR_NODO"` y `requiere_humano is True`;
    - `activo == "web-banking"`;
    - `lateral["origen"] == "taquilla"`, `lateral["accion_original"] == "BLOQUEAR_IP"`,
      `lateral["params_original"] == {"ip": "10.200.0.10"}`, `lateral["ejecutor"] == "fw-core"` y
      `lateral["aislable"] is True`.
  - `test_accion_automatica_no_se_toca`: con el actor interno en `automatica`, `accion_final` sigue
    BLOQUEAR_IP sin humano y la decisión no lleva `lateral` con `accion_original` sustituida.
  - `test_veto_duro_no_se_levanta`: con un `filtro` original `{"resultado":"veta","accion_final":None,"requiere_humano":True}`,
    `aplicar(...)` devuelve la acción y el filtro sin cambios.
  - `test_no_aislable_queda_como_hoy`: sin `ip_gestion`, `accion_final == "BLOQUEAR_IP"`,
    `lateral["aislable"] is False` y `motivo_no_aislable` no vacío.
  - `test_otras_familias_no_cambian`: la alerta de DoS (`familia: denegacion_servicio`) sigue con
    LIMITAR_BANDA.
  - `test_determinista`: dos llamadas a `procesar` con la misma entrada dan el mismo `lateral` y la misma
    `accion_final`.

- [ ] **Step 2: Run them to see them fail.** Run:
  `PYTHONPATH=.:backend python3 -m unittest backend.tests.test_lateral -v`. Expected: ImportError
  (`mdr.motor.lateral`).

- [ ] **Step 3: Implement** `detectar` y `aplicar` en `backend/mdr/motor/lateral.py`.
  - En `triaje.procesar`, **sube** el bloque `politica.proponer` + `perfilm.filtrar` + la revisión de
    `no_soportada` por encima de la llamada a `justificar_fn`, y llama ahí a `lateral.aplicar`. El
    orden no cambia ninguna salida: justificar no depende del filtro.
  - Recalcula `impacto` con la acción devuelta.
  - Pon el `lateral` en el contexto (`ctx["lateral"]`) para que la tarea 4 lo use, y pásalo a
    `traza.construir`, que lo añade como `**({"lateral": ...} if ...)`, junto a `cadena`.

- [ ] **Step 4: Run them to see them pass,** and then the evaluation. Run the test of step 2
  (expected: OK), plus:
  - `python3 -m unittest discover -s backend/tests`;
  - `python3 -m unittest discover -s evaluacion/tests`;
  - `python3 -m evaluacion.campana --sin-llm`.

  Expected: las canónicas idénticas. Si una prueba de evaluación fija la acción de las 84 decisiones
  laterales, actualízala con un comentario que cite el diseño. Borra el `campana-*.json`.

- [ ] **Step 5: Commit**: `feat(lateral): el motor propone aislar el equipo interno que ataca`.

### Task 2: La orden y la contención del aislamiento lateral

**Files:**
- Modify: `backend/mdr/motor/orden.py` (`construir`), `backend/mdr/accion/contenciones.py` (`activas`)
- Test: `backend/tests/test_orden.py` y `backend/tests/test_contenciones.py`

**Interfaces:**
- Consumes: la clave `lateral` de la tarea 1.
- Produces:
  - `orden.construir(decision, alerta, perfil)`: para AISLAR_NODO usa
    `host = (decision.get("lateral") or {}).get("origen") or decision["activo"]`. La orden lleva
    `nodo_objetivo = host`, `nodo_ip = ip de ejecutor_aislamiento(perfil, host)` y
    `params.ip_nodo = ip_de(perfil, host)`.
  - En `contenciones.activas`, un AISLAR_NODO tiene `objetivo = params["ip_nodo"]` (también la FIM).

- [ ] **Step 1: Write the failing tests:**
  - `test_aislar_lateral_aisla_el_origen_no_la_victima`: decisión `{"accion_final":"AISLAR_NODO","activo":"web-banking","lateral":{"origen":"taquilla"},"id_decision":"X"}`
    con el perfil de la tarea 1 da `nodo_objetivo == "taquilla"`, `params["ip_nodo"] == "10.200.0.10"`
    y un `nodo_ip` igual a la IP de fw-core.
  - `test_aislar_sin_lateral_sigue_aislando_el_activo`: sin `lateral`, `nodo_objetivo == "web-banking"`.
  - `test_contencion_de_aislar_lleva_la_ip_del_host_como_objetivo`: un registro con
    `orden.accion_id == "AISLAR_NODO"` y `params.ip_nodo == "10.200.0.10"` aparece en
    `activas(...)` con `objetivo == "10.200.0.10"`.

- [ ] **Step 2: Run them to see them fail.** Expected: `nodo_objetivo == "web-banking"` y `objetivo` None.

- [ ] **Step 3: Implement** los dos cambios. Comprueba con grep que ninguna lectura de contenciones
  asume `nodo == activo` de la decisión (`revertir.py`, `expiracion.py`, `tablero.estado_red`). Si
  alguna lo asume, corrígela y añade su prueba.

- [ ] **Step 4: Run** the step 1 tests and the whole backend suite. Expected: OK.

- [ ] **Step 5: Commit**: `feat(lateral): la orden aísla el origen y la contención enseña su IP`.

### Task 3: El lazo de aprobación, el daemon y la API

**Files:**
- Modify:
  - `backend/mdr/servicio/lazo.py` (`aplicar_veredicto` y la ruta bloqueante);
  - `backend/mdr/servicio/validacion.py` (`pedir`);
  - `backend/mdr/servicio/stream.py` (`_entrada_cola`, `resolver`, `_resolver_menu`, la inyección del
    perfil, la supresión);
  - `backend/mdr/servicio/tablero.py` (`_vista_pendiente`).
- Test: `backend/tests/test_lazo.py`, `backend/tests/test_stream.py` y `backend/tests/test_tablero.py`
  .

**Interfaces:**
- Consumes: `lateral` (tarea 1), `orden.construir` (tarea 2).
- Produces:
  - `lazo.aplicar_veredicto(..., alternativa=False)`. Con `veredicto="aprobar"` y `alternativa=True`
    sobre una decisión con `lateral.accion_original`, ejecuta
    `{**decision, "accion_final": lateral["accion_original"]}` sin `lateral` (bloqueo en la víctima, con
    su verificación y su escalada de siempre). Todo veredicto `aprobar` deja `accion_elegida` en el
    registro: la acción original o `AISLAR_NODO`.
  - El menú de la tarjeta con `lateral` y `aislable` tiene una cuarta opción, y el prompt pasa a
    `Elige [1-4]: `. El texto de la opción 4 es:
    - `solo bloquear su IP — en <atacado>` si la acción original es BLOQUEAR_IP;
    - `solo cortar su conexión — en <atacado>` si es MATAR_CONEXION.
  - `resolver`: la respuesta `"4"` en una tarjeta con `lateral` equivale a aprobar con la alternativa.
    En cualquier otra tarjeta devuelve `False`, y la API responde 409 «pendiente no vigente». Nunca la
    toma como rechazo.
  - `validacion.pedir` (terminal) ofrece la misma opción 4 y devuelve
    `{"veredicto":"aprobar","clase_nueva":None,"alternativa":True}`.
  - `_vista_pendiente` incluye `"lateral": dec.get("lateral")`.
  - El daemon pone `perfil["respuesta_lateral"] = compromisos.habilitado()` donde ya inyecta
    `activos_comprometidos`.
  - **Origen ya aislado:** antes de encolar una decisión lateral, si
    `contenciones.activas(registros, catalogo)` tiene un AISLAR_NODO vivo con
    `nodo == lateral["origen"]`, la decisión se traza como repetición suprimida («origen <origen> ya
    aislado»), por el mismo camino que la supresión por (IP, familia), y no se encola.

- [ ] **Step 1: Write the failing tests:**
  - `test_aprobar_lateral_aisla_el_origen`: con un ejecutor falso, `aplicar_veredicto(..., veredicto="aprobar")`
    produce una orden AISLAR_NODO sobre taquilla y `accion_elegida == "AISLAR_NODO"`.
  - `test_alternativa_bloquea_en_la_victima`: con `alternativa=True`, la orden es BLOQUEAR_IP en
    web-banking con `params.ip == "10.200.0.10"`, `veredicto_humano == "aprobar"` y
    `accion_elegida == "BLOQUEAR_IP"`.
  - `test_menu_lateral_tiene_cuatro_opciones`: las líneas de `_entrada_cola` incluyen
    `4) solo bloquear su IP — en web-banking` y el prompt es `Elige [1-4]: `. Sin `lateral`, siguen
    las tres de siempre.
  - `test_respuesta_4_sin_lateral_no_rechaza`: sobre una tarjeta normal, `resolver(pid, "4")` es
    `False` y la tarjeta sigue en la cola sin trazar (Review Focus 3).
  - `test_respuesta_4_con_lateral_ejecuta_la_alternativa`: sobre una tarjeta lateral, la traza recibe
    `accion_elegida == "BLOQUEAR_IP"`.
  - `test_restaurar_tarjeta_lateral_conserva_la_opcion_4`: una pendiente restaurada desde su registro
    `restaurar` sigue teniendo la opción 4 y `lateral` en `_vista_pendiente` (Review Focus 4).
  - `test_origen_ya_aislado_no_reabre_tarjeta`: con un AISLAR_NODO vivo sobre taquilla en los
    registros, una alerta lateral nueva de taquilla no se encola (Review Focus 5).
  - `test_interruptor_apagado_en_el_daemon`: con `TRIAJE_CORRELACION_LATERAL=0`, la decisión no lleva
    `lateral`.

- [ ] **Step 2: Run them to see them fail.**

- [ ] **Step 3: Implement.** En `/api/aprobar` no hace falta un campo nuevo: el visor manda
  `respuesta: "4"`.

  Desviación anotada del §5.5 del diseño (campo `alternativa`, 400): la tarjeta ya habla con números
  de menú, así que la alternativa es la opción 4, y una opción 4 no válida da el 409 de siempre.

- [ ] **Step 4: Run** the step 1 tests and the whole backend suite. Expected: OK.

- [ ] **Step 5: Commit**: `feat(lateral): aprobar aísla el origen; la opción 4 bloquea solo su IP`.

### Task 4: La justificación menciona el origen interno

**Files:**
- Modify: `backend/mdr/motor/analisis.py` (`justificar`) y
  `backend/mdr/explicacion/justificador_llm.py` (`construir_prompt`, `VERSION_JUSTIFICADOR`,
  `VERSION_ESTRUCTURADA`)
- Test: `backend/tests/test_analisis.py` y
  `backend/tests/test_justificador_llm.py`

**Interfaces:**
- Consumes: `ctx["lateral"]` (tarea 1).

- [ ] **Step 1: Write the failing tests:**
  - `test_plantilla_lateral_nombra_el_origen_y_el_aislamiento`: con `ctx["lateral"] = {"origen":"taquilla","aislable":True,...}`,
    el texto contiene `taquilla` y `aislar`. Sin `lateral`, el texto es igual que hoy.
  - `test_prompt_lateral_pide_mencionar_el_aislamiento`: `construir_prompt` incluye
    `el origen es el equipo interno taquilla` y `se propone aislarlo`. Si `aislable` es falso, no
    menciona aislar.
  - `test_version_llm_10`: `VERSION_JUSTIFICADOR == "llm-10"` y `VERSION_ESTRUCTURADA == "llm-10e"`.

- [ ] **Step 2: Run them to see them fail.**

- [ ] **Step 3: Implement.** Sanea el nombre del origen con `analisis._sanear`, como `act`/`svc`.
  Actualiza las pruebas que fijan `llm-9`, y los documentos vigentes que lo citan (RUNBOOK). No toques
  los informes de `evaluacion/resultados/`.

- [ ] **Step 4: Run** the step 1 tests, the backend suite and the evaluation suite. Expected: OK.

- [ ] **Step 5: Commit**: `feat(lateral): la justificación nombra el origen interno (llm-10)`.

### Task 5: La tarjeta en el visor

**Files:**
- Modify:
  - `frontend/src/api.ts` (`PendienteSchema`: `lateral`);
  - `frontend/src/components/Aprobaciones.tsx` (bloque y botón);
  - `frontend/src/decisiones.ts` (frase en «Respuesta»).
- Test: `frontend/src/components/Aprobaciones.test.tsx`, `frontend/src/decisiones.test.ts`

**Interfaces:**
- Consumes: `lateral` en `/api/pendientes` (tarea 3), y `accion_elegida` y `lateral` en las decisiones
  de la traza.
- Produces: `LateralSchema` en `api.ts`, con las claves de §5.3 del diseño, todas `nullable().optional()`
  menos `origen` y `atacado`.

- [ ] **Step 1: Write the failing tests:**
  - `muestra «Por qué es lateral» y el botón de la alternativa`: con una pendiente con `lateral`
    (taquilla → web-banking, `aislable: true`) y la opción 4 en sus líneas, aparecen los textos
    `Por qué es lateral`, `taquilla` y `Solo bloquear su IP en web-banking`. Al pulsar el botón,
    `aprobar` se llama con respuesta `"4"`.
  - `sin lateral no hay bloque ni botón extra`.
  - `aislable falso explica por qué no se puede aislar`: aparece el `motivo_no_aislable` y no hay
    botón de la alternativa.
  - En `decisiones.test.ts`: una decisión con `lateral` y `accion_elegida: "BLOQUEAR_IP"` da la frase
    `propuso aislar el origen interno taquilla; el analista eligió bloquear su IP`.

- [ ] **Step 2: Run them to see them fail.** Run: `cd frontend && npx vitest run src/components/Aprobaciones.test.tsx src/decisiones.test.ts`.

- [ ] **Step 3: Implement.** El bloque sigue el esquema de §5.6 del diseño. En `boton()`, las
  etiquetas `solo bloquear su IP` y `solo cortar su conexión` dan un botón `outline` con el texto
  «Solo bloquear su IP en <atacado>» o «Solo cortar su conexión en <atacado>». Sin etiquetas nuevas en
  la lista (D7).

- [ ] **Step 4: Run** `npx vitest run` and `npx tsc --noEmit`. Expected: OK.

- [ ] **Step 5: Commit**: `feat(lateral): la tarjeta explica el ataque lateral y ofrece la alternativa`.

### Task 6: Documentación y prueba en vivo

**Files:**
- Modify:
  - `CHANGELOG.md` (Sin publicar);
  - `README.md` (recuentos de pruebas);
  - `docs/05-fase5-implementacion-del-prototipo/diseno-correlacion-ampliada.md` (fila D8 de la tabla
    «Cómo quedó la Parte 2»: hecha, con enlace al diseño nuevo);
  - el manual de usuario y la referencia de la API, en `.md` (los ficheros que hoy describen
    Aprobaciones y `/api/aprobar`; búscalos con grep). Los PDF no se regeneran.

- [ ] **Step 1: Redacta** los cambios. El CHANGELOG cita las 84 decisiones de evaluación que cambian de
  acción y las canónicas intactas.

- [ ] **Step 2: Run** las cinco suites y `campana --sin-llm`. Expected: todo OK, canónicas idénticas.

- [ ] **Step 3: Commit**: `docs(lateral): CHANGELOG, manual y API de la respuesta lateral`.

- [ ] **Step 4: Prueba en vivo** (la hace el controlador, con el permiso del usuario para reinstalar
  srv-mdr): `sh lab/demo-servidor/levantar.sh`, luego `sh lab/banco/banco.sh atacar lateral taquilla web-banking`.
  - Comprueba que la tarjeta es «→ AISLAR_NODO (taquilla)» con la opción 4.
  - Aprueba: la regla FORWARD de 10.200.0.10 está en su cortafuegos. Revierte con `/api/revertir`.
  - Repite y elige la opción 4: la regla INPUT de 10.200.0.10 está en web-banking. Revierte.

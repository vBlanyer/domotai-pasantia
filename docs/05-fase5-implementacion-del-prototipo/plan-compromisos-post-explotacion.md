# Equipos comprometidos (post-explotación) en `main` — plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: superpowers:subagent-driven-development (recomendada) o
> superpowers:executing-plans para ejecutarlo tarea a tarea. Los pasos usan casillas (`- [ ]`).

**Objetivo:** integrar en `main` el ciclo de vida de equipos posiblemente comprometidos (commit `584a766`
de `feat/estado-compromiso-activos`), corregir lo que la revisión del 14/12 encontró y alinearlo con las
decisiones de diseño ya tomadas, hasta dejarlo validado en vivo en el banco y documentado.

**Arquitectura:** se conserva la de la rama. El estado vive en el servicio (`servicio/compromisos.py`,
fichero `compromisos.json` junto a la traza o `estado_sistema` en la BD); el daemon lo inyecta en el
perfil vivo (`perfil["activos_comprometidos"]`) y el motor, puro, reacciona a ese mapa. Cada cambio de
estado deja un registro `compromiso_activo` en la traza firmada. La evaluación por lotes no inyecta el
mapa, así que no pasa por aquí.

**Tecnología:** Python 3 (unittest, stdlib + PyYAML), React + TypeScript + zod (vitest).

**Spec:** [MEJORAS-FUTURAS.md §1](../../MEJORAS-FUTURAS.md) (nota del usuario, 08/12/2026) y
[diseno-correlacion-ampliada.md](diseno-correlacion-ampliada.md), «No objetivos», «Mecanismo común» y
Parte 2 (25/11/2026). Donde se contradicen, manda lo que se decida en «Decisiones a confirmar».

---

## 1. Qué abordamos y por qué

**El problema.** Contener un ataque de post-explotación (bloquear el C2, cortar la sesión del intruso)
detiene el daño inmediato pero **no limpia el equipo**: el atacante puede cambiar de C2 o conservar
persistencia. Hasta ahora el MDR solo recordaba IPs (watchlist) y reglas (contenciones); no tenía un
estado por equipo «posiblemente comprometido» que sobreviva a la reversión o caducidad de una regla. Eso
deja tres huecos: el analista no ve qué equipos siguen sin remediar, un equipo comprometido conserva su
confianza (p. ej. como origen legítimo) y nada obliga a cerrar el caso con un criterio auditado.

**Lo que ya existe (rama, commit `584a766`, 14/12).** El ciclo de vida completo (marcado automático,
investigación, vigilancia 24–72 h, reapertura, cierre con criterio), las medidas lógicas, la API
`/api/compromisos` con RBAC, la persistencia dual, y la consola (Red, Panel, Aprobaciones, informe PDF,
Asistente IA). Pruebas en verde: backend 1824, evaluación 71, frontend 599. Probado el 14/12 con un
daemon aislado y escenario sintético: funciona de punta a punta.

**Lo que hay que abordar antes de darlo por bueno**, y por qué:

| # | Qué | Por qué |
|---|---|---|
| 1 | Los registros `compromiso_activo` cuentan como decisiones | **Bug.** Llevan la clase y el `id_decision` de la decisión que los disparó y no están en las listas de «no decisión». Visto en la consola: Panel «Decisiones hoy» 5 en vez de 1, filas fantasma en «Últimas decisiones», «recibidos» de más en Red. Falsea las métricas, que son la evidencia del proyecto. |
| 2 | La rama **retiene** contenciones automáticas si el equipo atacado está comprometido | Contradice el no-objetivo del 25/11 («no frenar una contención urgente: la correlación avisa y prioriza, no retiene»). Un D1 contra `web-banking` comprometido dejaría de bloquearse solo. |
| 3 | Reclasificar como falso positivo no anula el marcado | El diseño del 25/11 dice que deja de contar si el analista lo reclasifica como FP. Hoy hay que cerrarlo a mano dos veces. |
| 4 | El movimiento lateral (K1) marca también a dispositivos de red | Con NAT, las alertas pueden llegar con la IP del gateway: se marcaría el cortafuegos como comprometido. |
| 5 | `erradicado` se acepta sin ninguna verificación | La nota del 08/12 exige revisión de solo lectura (OBS_*) para erradicar. |
| 6 | `compromisos.json` se escribe con permisos por defecto y un fichero corrupto se lee como vacío y se sobrescribe | Las trazas son `0600` por diseño; y perder en silencio un compromiso abierto **relaja** (fail-open). |
| 7 | Sin interruptor | Convención del proyecto (`TRIAJE_CORRELACION_LOGIN`) y del diseño (`TRIAJE_CORRELACION_LATERAL`). |
| 8 | Etiquetas nuevas en listas (Aprobaciones, «Equipos más atacados»), una de ellas cortada | Criterio del usuario del 25/11: no cambiar las listas, solo detalles y mapa. |
| 9 | «Riesgo: bajo» junto a «Posiblemente comprometido» en la ficha de Red | Incoherente: el riesgo del equipo ignora el compromiso. |
| 10 | Nunca se ejercitó en el banco real, y no hay documentación | Es la validación que exige el diseño, y la entrega exige CHANGELOG, manuales y referencia de API. |

## 2. Decisiones a confirmar

Las tareas asumen la **recomendación**. Si el usuario elige otra cosa, cambia la tarea indicada.

| # | Pregunta | Recomendación | Alternativa | Tarea |
|---|---|---|---|---|
| D1 | ¿Se retiene una contención automática cuando el equipo atacado está comprometido? | **No.** Se ejecuta si la política lo permite; la decisión lleva el contexto y «valorar AISLAR_NODO» | Mantener la retención de la rama | 3 |
| D2 | ¿Reclasificar como FP la decisión que marcó al equipo lo desmarca? | **Sí**, si era su única señal y sigue en `posiblemente_comprometido`. Rechazar **no** desmarca (no aislar ≠ limpio) | No desmarcar nunca | 4 |
| D3 | ¿Quién cuenta como origen de un movimiento lateral? | **Solo `activo_interno`** del perfil (nunca `dispositivo_red`; la IP de gestión ya queda fuera) | Como la rama (también `dispositivo_red`) | 4 |
| D4 | ¿Clases que marcan? | **Las 5 de la nota del 08/12** (`vp_acceso_consumado`, `vp_abuso_cuenta`, `vp_integridad`, `vp_exfiltracion`, `vp_malware`) | Las 3 del diseño del 25/11 | — |
| D5 | ¿`erradicado` exige verificaciones? | **Sí, al menos una** de OBS_PROCESOS / OBS_CONEXIONES / OBS_PUERTOS (declaradas por el operador) | Opcionales | 5 |
| D6 | ¿Interruptor y valor por defecto? | **`TRIAJE_CORRELACION_LATERAL`, encendido**; `=0` apaga todo | Apagado por defecto | 6 |
| D7 | ¿Etiquetas en listas? | **Quitar** las de la fila de Aprobaciones y de «Equipos más atacados». **Mantener** el grupo de «Te toca» (la nota del 08/12 pide verlo en el Panel), «Lo que exige atención» de Red, el anillo del mapa, la ficha y la banda del detalle de Aprobaciones | Dejarlas y solo arreglar el corte | 7 |
| D8 | ¿Respuesta lateral del diseño del 25/11 (cambiar la acción a AISLAR_NODO del origen, con «Solo bloquear su IP» como alternativa)? | **Fuera de este plan**: necesita cambios en el lazo de aprobación. Aquí se queda la prioridad +1 y la suspensión de confianza de la nota del 08/12. Se anota como plan siguiente | Incluirla ahora | — |
| D9 | ¿Vista Incidentes (la pide la nota del 08/12)? | **Fuera** (YAGNI): Red y Panel ya lo muestran; Incidentes agrupa por /24 de origen, no por equipo | Añadir un bloque en el detalle del incidente | — |

## 3. Requisitos funcionales

Numeración propia de esta funcionalidad (`RF-C`), con el requisito del proyecto que concreta entre
paréntesis ([requisitos.md](../02-fase2-estado-del-arte/requisitos.md)).

| ID | Requisito | Tarea |
|---|---|---|
| RF-C01 | Marcar automáticamente como `posiblemente_comprometido` el **activo** de toda decisión de clase de post-explotación (D4), **también si espera al analista**, con la hora de la decisión (RF-02, RF-04) | 0 |
| RF-C02 | Marcar el **origen** de un ataque lateral: alerta de clase `vp_*` cuyo `origen_ip` es un `activo_interno` inventariado distinto del activo atacado (D3) | 4 |
| RF-C03 | Ciclo de vida `posiblemente_comprometido → en_investigacion → vigilancia → normal`. Ningún estado vuelve a `normal` solo, salvo `vigilancia` al vencer su ventana | 0 |
| RF-C04 | Reapertura automática a `posiblemente_comprometido` si llega una señal de RF-C01/RF-C02 durante `vigilancia`, contando reaperturas | 0 |
| RF-C05 | Cierre manual con criterio `falso_positivo` / `reconstruido` (a `normal`) o `erradicado` (a `vigilancia` 24–72 h, por defecto 48 h, con ≥ 1 verificación, D5). Nota obligatoria. Solo rol operador o admin (RF-08) | 0, 5 |
| RF-C06 | Si el analista reclasifica como falso positivo la decisión que marcó al equipo y era su única señal, el equipo vuelve a `normal` con el evento `anulado_por_reclasificacion`. Rechazar no desmarca (D2) | 4 |
| RF-C07 | Medidas mientras el equipo esté en `posiblemente_comprometido` o `en_investigacion`: (a) un origen legítimo comprometido pierde esa confianza; (b) toda alerta de amenaza **desde** él sube +1 de prioridad, con tope 4; (c) las alertas sobre él o desde él **no se suprimen**; (d) la decisión lleva `compromiso_contexto` con el texto «valorar AISLAR_NODO». **Nunca** cambia `accion_final`, `requiere_humano` ni `resultado_filtro` (D1) | 0, 3 |
| RF-C08 | Cada cambio de estado deja en la traza firmada un registro `tipo: compromiso_activo` con **id propio** (`compromiso~<activo>~<ts>`) y la decisión que lo causó en `id_decision_origen`. No es una decisión: no cuenta en métricas, Panel, Red ni Decisiones; aparece en Trazas como registro del sistema (RF-09) | 1, 2 |
| RF-C09 | La consola muestra el estado en el mapa y la ficha de Red, en «Lo que exige atención» y en «Te toca», en el detalle de Aprobaciones, en el informe PDF y en el contexto del Asistente IA. El riesgo del equipo es al menos «alto» mientras esté comprometido | 0, 7 |
| RF-C10 | `GET /api/compromisos[?solo_activos=1]` lista el estado; `POST /api/compromisos` aplica `remediar` / `investigar` / `marcar` (RF-13) | 0, 5 |
| RF-C11 | `TRIAJE_CORRELACION_LATERAL=0` apaga el marcado, las medidas y el POST (409). El GET sigue mostrando lo guardado | 6 |

## 4. Requisitos no funcionales

| ID | Requisito | Cómo se verifica |
|---|---|---|
| RNF-C01 | **Cifras canónicas intactas** (RF-14, RNF-03): la evaluación por lotes no inyecta el mapa | `evaluacion/tests` 71, `lab/dataset/tests` 40, `lab/banco/tests` 196 en verde y sin cambios en `evaluacion/resultados/` |
| RNF-C02 | **Nunca más permisivo** (RF-17, RF-19): contra el equipo comprometido, `accion_final`, `requiere_humano` y `resultado_filtro` son idénticos con y sin compromiso (D1); desde un origen comprometido solo puede endurecer (la suspensión de RF-C07a lo saca de los legítimos), nunca ejecutar solo algo que sin compromiso no ejecutaba; la prioridad nunca baja. *(Corregido tras la revisión final del 14/12: la redacción anterior, «idénticos siempre», contradecía RF-C07a.)* | Prueba de propiedad en la tarea 3 |
| RNF-C03 | **Integridad y auditoría** (RF-09, RNF-08): la traza con registros `compromiso_activo` verifica (`/api/verificar` ok); `compromisos.json` con permisos `0600`; escrituras atómicas | Tareas 1 y 5 |
| RNF-C04 | **Fail-closed en persistencia** (RNF-09): un `compromisos.json` ilegible no se sobrescribe; se renombra a `compromisos.json.corrupto-<ts>`, se avisa por stderr y se sigue con el resto | Tarea 5 |
| RNF-C05 | **Latencia** (RNF-04): sobrecoste de `perfil_con_vigilancia` < 5 ms por incidente con 20 equipos marcados | Tarea 8 |
| RNF-C06 | **Capas** (contrato de `test_arquitectura`): `motor/` no importa `servicio/` | `backend/tests/test_arquitectura.py` en verde |
| RNF-C07 | **Seguridad** (RNF-08): los textos de cliente (`activo`, `nota`) se sanean antes de la terminal (`validacion.texto_terminal`) y de la justificación (`_sanear`); RBAC en el POST | Pruebas existentes + tarea 5 |
| RNF-C08 | **Consola con cambios mínimos** (criterio del 25/11, D7) | Tarea 7 |
| RNF-C09 | **Reproducibilidad** (RNF-03): con el mismo estado guardado y la misma alerta, la misma decisión | Las pruebas fijan `ahora` y el fichero de estado |
| RNF-C10 | **Documentación y adaptabilidad** (RNF-10, RNF-14): interruptor y criterios documentados; nada específico del banco en el código | Tarea 10 |

## Restricciones globales

- Se trabaja **en `main`** (decisión del usuario, 14/12). Commits terminados en
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. **Push solo con permiso del usuario.**
- Suites que deben seguir en verde tras cada tarea:
  `for d in backend evaluacion lab/dataset lab/banco lab/portatil lab/geo_demo lab/oficina; do PYTHONPATH=.:backend python3 -m unittest discover -s "$d/tests" -p "test_*.py"; done`
  y `cd frontend && npm run typecheck && npx vitest run`.
- Los estados válidos y sus nombres no cambian: `posiblemente_comprometido`, `en_investigacion`,
  `vigilancia`, `normal`. Criterios: `falso_positivo`, `erradicado`, `reconstruido`.
- Ventana de vigilancia: 24–72 h, defecto 48 (`HORAS_VIGILANCIA_*` en `compromisos.py`).
- `motor/` no lee ficheros ni BD: el servicio inyecta `perfil["activos_comprometidos"]`.

## Foco de revisión

1. **Dos cambios del mismo equipo en el mismo segundo** (p. ej. apertura y nueva señal en un lote) deben
   dar dos registros con id distinto y la cadena debe verificar → prueba en la tarea 1.
2. **Alerta con la IP del gateway como origen** (NAT): no marca `fw-core` ni `fw-edge` → prueba en la
   tarea 4.
3. **Reclasificar como FP una decisión que no era la única señal**: el equipo sigue marcado y solo se
   retira ese disparador → prueba en la tarea 4.
4. **`compromisos.json` vacío, truncado o con JSON inválido**: no se pierde ni se pisa el fichero; se
   conserva la copia → prueba en la tarea 5.
5. **Reinicio del daemon con equipos marcados**: la primera alerta tras arrancar ya trae las medidas y la
   supresión no vuelve → paso de la validación en vivo (tarea 9).

---

### Task 0 (tarea): Integrar el commit en `main` y fijar la línea base

**Ficheros:** ninguno nuevo (`main` es la base exacta de la rama: avance rápido).

- [ ] **Paso 1:** `git checkout main && git merge --ff-only feat/estado-compromiso-activos`
  Esperado: `Fast-forward`, `main` en `584a766`.
- [ ] **Paso 2:** ejecutar las suites de «Restricciones globales».
  Esperado: backend 1824 OK, evaluación 71, dataset 40, banco 196, portátil 14, geo 12, oficina 9;
  frontend 599 y `tsc` limpio.

### Task 1 (tarea): el registro `compromiso_activo` no es una decisión (backend)

**Ficheros:**
- Modificar: `backend/mdr/servicio/compromisos.py` (`_evento_traza`)
- Modificar: `backend/mdr/servicio/tablero.py` (`_NO_DECISIONES`)
- Modificar: `backend/mdr/servicio/persistencia_db.py` (rama `compromiso_activo` de `registrar_evento`, si lee `id_decision`)
- Probar: `backend/tests/test_compromisos.py`

**Interfaces:**
- Produce: registro `{"tipo": "compromiso_activo", "id_decision": "compromiso~<activo>~<ts>", "id_decision_origen": <id de la decisión o ausente>, "activo", "evento", "estado_anterior", "estado_nuevo", "operador", …}`.
  El resto de campos de `_evento_traza` no cambia.

- [ ] **Paso 1: pruebas que fallan** en `TestRegistroDeTraza`:
  - `test_registro_lleva_id_propio_y_la_decision_en_origen`: tras `registrar_desde_decision` de una
    decisión `D-1` `vp_exfiltracion` contra `web-banking`, el evento cumple
    `ev["id_decision"].startswith("compromiso~web-banking~")` y `ev["id_decision_origen"] == "D-1"`.
  - `test_registros_del_mismo_segundo_tienen_ids_distintos`: dos transiciones de `web-banking` y
    `api-movil` con el mismo `ahora` → ids distintos.
  - `test_no_cuenta_como_decision`: `tablero.metricas([dec] + eventos)["total"] == 1`,
    `tablero.relaciones(ev, tablero.ips_de(PERFIL)) == {}`.
  - `test_traza_con_registros_de_compromiso_verifica`: escribir decisión + eventos con la cadena de
    `traza` y `traza.verificar(regs)["valida"] is True`.
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL (`id_decision == "D-1"`, `total == 2`).
- [ ] **Paso 3:** en `_evento_traza`, `id_decision = f"compromiso~{activo}~{ts}"` y el id de la decisión
  en `id_decision_origen`. Añadir `"compromiso_activo"` a `_NO_DECISIONES`. Si `persistencia_db` usaba
  `reg["id_decision"]` para este tipo, que lea `id_decision_origen`.
- [ ] **Paso 4:** suites del backend en verde.
- [ ] **Paso 5:** commit `fix(compromisos): registro de traza propio que no cuenta como decision`.

### Task 2 (tarea): el visor trata `compromiso_activo` como registro del sistema

**Ficheros:**
- Modificar: `frontend/src/datos.ts` (`NO_DECISIONES`), `frontend/src/trazas.ts` (`SISTEMA` y
  `describirSistema`), `frontend/src/aprobaciones.ts` (`SISTEMA`), `frontend/src/red.ts` (`NO_DECISION`)
- Probar: `frontend/src/datos.test.ts`, `frontend/src/trazas.test.ts`, `frontend/src/panel.test.ts`

**Interfaces:**
- Consume: el registro de la tarea 1.
- Produce: `describirSistema(r)` para `tipo === "compromiso_activo"` →
  `{ titulo: "Compromiso de equipo", detalle: "<activo> · <cambio>[ · <criterio>][ · por <operador>]" }`, donde
  `<cambio>` es `<estado_anterior> → <estado_nuevo>` si difieren y `<evento>` si no (p. ej. «nueva señal»);
  `_` cambiado por espacio.
- **Visto en la maqueta del 14/12:** la fila salía «— → —» porque los campos se pierden por el camino. Hay
  que dejarlos pasar en dos sitios: `tablero._resumen_traza` (añadir `evento`, `estado_anterior`,
  `estado_nuevo`, `criterio` e `id_decision_origen` cuando `tipo == "compromiso_activo"`, igual que hace con
  `reversion`) y `DecisionSchema` en `frontend/src/api.ts` (los mismos cinco campos,
  `z.string().nullable().optional()`), porque zod descarta lo que no declara.

- [ ] **Paso 1: pruebas que fallan:**
  - `test_tablero` › `lista_trazas` de una traza con un `compromiso_activo` devuelve `estado_anterior`,
    `estado_nuevo` y `evento` en esa fila.
  - `api.test.ts` › `DecisionSchema.parse` conserva `estado_nuevo` de un `compromiso_activo`.
  - `datos.test.ts` › `esDecision` es `false` para `{ tipo: "compromiso_activo" }`.
  - `trazas.test.ts` › la categoría de un `compromiso_activo` es `"sistema"` y `describirSistema` da el
    título y el detalle de arriba para `{activo:"web-banking", estado_anterior:"normal", estado_nuevo:"posiblemente_comprometido", operador:"sistema"}`.
  - `panel.test.ts` › con una decisión y un `compromiso_activo` del mismo día, «decisiones de hoy» es 1 y
    «últimas decisiones» no contiene el registro de compromiso.
- [ ] **Paso 2:** `npx vitest run src/datos.test.ts src/trazas.test.ts src/panel.test.ts`. Esperado: FAIL.
- [ ] **Paso 3:** añadir `"compromiso_activo"` a los cuatro conjuntos y el `case` de `describirSistema`;
  dejar pasar los cinco campos en `_resumen_traza` y en `DecisionSchema`.
- [ ] **Paso 4:** frontend en verde.
- [ ] **Paso 5:** commit `fix(visor): compromiso_activo es un registro del sistema`.

### Task 3 (tarea): el compromiso nunca retiene ni relaja una contención (D1)

**Ficheros:**
- Modificar: `backend/mdr/motor/triaje.py` (quitar el bloque «Medida lógica 2» que pone `requiere_humano`)
- Modificar: `backend/tests/test_compromisos.py`
  (`test_medida2_triaje_escala_humano_y_sugiere_aislar_y_stream_no_suprime` → renombrar a
  `test_medida2_avisa_sin_retener_y_stream_no_suprime`)

**Interfaces:** `compromiso_contexto` (de `analisis.aviso_compromiso`) se mantiene igual.

- [ ] **Paso 1: pruebas que fallan:**
  - En la prueba renombrada: `dec["requiere_humano"]` es el mismo que sin el mapa de compromisos, y
    `dec["compromiso_contexto"]["sugerir_aislar"] is True`.
  - `test_nunca_relaja_ni_retiene` (RNF-C02): para cada familia del banco (una alerta por familia de
    `familias.yml`, contra `web-banking`, desde `198.51.100.77` y desde `10.40.0.10`), comparar
    `triaje.procesar` con `PERFIL` y con `perfil_con_vigilancia(PERFIL, None, ruta)` con `web-banking` y
    `middleware` marcados: `accion_final`, `requiere_humano` y `resultado_filtro` iguales, y
    `prioridad_con >= prioridad_sin`.
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL en `requiere_humano`.
- [ ] **Paso 3:** quitar el bloque de `triaje.py`; ajustar el comentario de `aviso_compromiso` («guía al
  analista; no retiene»).
- [ ] **Paso 4:** suites en verde (incluidas evaluación y banco: RNF-C01).
- [ ] **Paso 5:** commit `fix(compromisos): avisar sin retener la contencion (no-objetivo del 25/11)`.

### Task 4 (tarea): quién se marca y quién se desmarca (D2, D3)

**Ficheros:**
- Modificar: `backend/mdr/servicio/compromisos.py` (`_activo_por_ip`, función nueva)
- Modificar: `backend/mdr/servicio/stream.py` (`_registrar_compromiso` dentro de `ejecutar`)
- Probar: `backend/tests/test_compromisos.py`

**Interfaces:**
- Produce: `compromisos.anular_por_reclasificacion(id_decision: str, operador: str | None = None, ruta=None, puente_db=None, escribir_traza=None, ahora=None) -> list[dict]`.
  Devuelve los cambios con la misma forma que `registrar_desde_decision`. Por cada equipo cuyo historial
  de `disparadores` contenga `id_decision`: quita ese disparador; si no quedan disparadores y el estado
  es `posiblemente_comprometido`, pasa a `normal` con `evento: "anulado_por_reclasificacion"` y
  `cerrado_en`; si quedan, deja el estado y añade al historial `evento: "senal_retirada"`.
  Escribe el registro de traza de la tarea 1 por cada cambio.

- [ ] **Paso 1: pruebas que fallan:**
  - `test_lateral_no_marca_dispositivos_de_red`: decisión `vp_intento_acceso` con `origen_ip`
    `10.0.0.1` (`fw-core`) contra `core-db` → `detectar_disparadores(...)` no contiene `fw-core`.
  - `test_lateral_marca_activo_interno`: igual con `10.40.0.10` → marca `middleware` con
    `motivo == "movimiento_lateral_interno"`.
  - `test_reclasificar_fp_desmarca_si_era_la_unica_senal`: marcar `web-banking` por `D-1` y
    `anular_por_reclasificacion("D-1", operador="laura")` → estado `normal`, último evento del historial
    `anulado_por_reclasificacion`.
  - `test_reclasificar_fp_con_mas_senales_no_desmarca`: marcar por `D-1` y por `D-2`; anular `D-1` →
    sigue `posiblemente_comprometido`, ningún disparador con `D-1`.
  - `test_rechazar_no_desmarca`: en `stream.ejecutar` con lector web que responde «rechazar» a una
    decisión `vp_exfiltracion` → el equipo sigue marcado.
  - `test_reclasificar_fp_en_stream_desmarca`: igual con veredicto `reclasificar` a una clase `fp_*` →
    `normal`.
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL (`fw-core` marcado; función inexistente).
- [ ] **Paso 3:** `_activo_por_ip` acepta solo `tipo == "activo_interno"`. Implementar
  `anular_por_reclasificacion`. En `_registrar_compromiso` (stream): si
  `decision.get("veredicto_humano") == "reclasificar"` y `clase_reclasificada` empieza por `fp_`, llamar
  a `anular_por_reclasificacion(decision["id_decision"], operador=decision.get("veredicto_por"), …)` en
  vez de `registrar_desde_decision`, escribiendo la línea de terminal «✓ Compromiso anulado: <activo>».
- [ ] **Paso 4:** suites en verde.
- [ ] **Paso 5:** commit `feat(compromisos): lateral solo desde activos internos y FP reclasificado desmarca`.

### Task 5 (tarea): remediación estricta y persistencia que no pierde estado (D5, RNF-C03, RNF-C04)

**Ficheros:**
- Modificar: `backend/mdr/servicio/compromisos.py` (`transicionar`, `_cargar_fichero`, `_guardar_fichero`)
- Modificar: `frontend/src/components/CompromisoPanel.tsx` (botón «Firmar y aplicar»)
- Probar: `backend/tests/test_compromisos.py`, `frontend/src/components/CompromisoPanel.test.tsx`

**Interfaces:**
- `transicionar(..., accion="remediar", criterio="erradicado", verificaciones=[])` lanza
  `ValueError("erradicado exige al menos una verificación de solo lectura (OBS_PROCESOS, OBS_CONEXIONES u OBS_PUERTOS)")`;
  la API responde 400 con ese texto.

- [ ] **Paso 1: pruebas que fallan:**
  - `test_erradicado_sin_verificaciones_es_400`: el POST a `/api/compromisos` con `criterio: "erradicado"`
    y `verificaciones: []` → 400 y el mensaje de arriba; con `["OBS_PROCESOS"]` → 200 y `vigilancia`.
  - `test_fichero_con_permisos_0600`: tras cualquier escritura,
    `stat.S_IMODE(os.stat(ruta).st_mode) == 0o600`.
  - `test_fichero_corrupto_no_se_pisa`: escribir `"{no es json"` en `compromisos.json`;
    `registrar_desde_decision(...)` → existe `compromisos.json.corrupto-*` con el contenido original y el
    fichero nuevo contiene el equipo recién marcado.
  - `CompromisoPanel.test.tsx` › con criterio «Erradicado» y ninguna verificación marcada, «Firmar y
    aplicar» está deshabilitado y se lee «Marca al menos una verificación».
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL.
- [ ] **Paso 3:** validación en `transicionar`; `_guardar_fichero` crea el temporal con
  `os.open(tmp, O_WRONLY|O_CREAT|O_TRUNC, 0o600)`; `_cargar_fichero` distingue «no existe» (`{}`) de
  «ilegible» (renombra a `.corrupto-<AAAAMMDDTHHMMSSZ>`, avisa por stderr y devuelve `{}`). En el panel,
  deshabilitar el botón y mostrar el texto.
- [ ] **Paso 4:** suites en verde.
- [ ] **Paso 5:** commit `fix(compromisos): erradicado exige verificacion; fichero 0600 y sin perdida silenciosa`.

### Task 6 (tarea): interruptor `TRIAJE_CORRELACION_LATERAL` (D6)

**Ficheros:**
- Modificar: `backend/mdr/servicio/compromisos.py` (función nueva), `backend/mdr/servicio/stream.py`
  (`perfil_con_vigilancia`, `_registrar_compromiso`, `construir_web`), `backend/mdr/servicio/tablero.py`
  (POST `/api/compromisos`)
- Probar: `backend/tests/test_compromisos.py`

**Interfaces:**
- Produce: `compromisos.habilitado(entorno=os.environ) -> bool` (`entorno.get("TRIAJE_CORRELACION_LATERAL", "1") != "0"`).

- [ ] **Paso 1: pruebas que fallan** (con `entorno` inyectado o `unittest.mock.patch.dict(os.environ, …)`):
  - `test_apagado_no_marca`: `stream.ejecutar` con una exfiltración → no existe `compromisos.json`.
  - `test_apagado_no_inyecta_medidas`: con un fichero que marca `web-banking`,
    `perfil_con_vigilancia(...)` no trae `activos_comprometidos`.
  - `test_apagado_post_409_y_get_lista`: POST → 409; GET → la lista guardada.
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL.
- [ ] **Paso 3:** comprobar `habilitado()` en los tres puntos; al arrancar, si está apagado, una línea
  `[inicio] seguimiento de equipos comprometidos: apagado (TRIAJE_CORRELACION_LATERAL=0)`.
- [ ] **Paso 4:** suites en verde.
- [ ] **Paso 5:** commit `feat(compromisos): interruptor TRIAJE_CORRELACION_LATERAL`.

### Task 7 (tarea): consola con cambios mínimos y riesgo coherente (D7, RF-C09)

**Ficheros:**
- Modificar: `frontend/src/components/Aprobaciones.tsx` (quitar `CompromisoBadge` de `Fila`; la banda del
  `Inspector` se queda)
- Modificar: `frontend/src/components/Dashboard.tsx` (quitar la etiqueta de «Equipos más atacados» y
  `compPorEquipo` si queda sin uso; «Te toca» se queda)
- Modificar: `frontend/src/datos.ts` (`riesgoEquipo`), `frontend/src/components/PanelEquipo.tsx` (pasarle
  el compromiso)
- Modificar: `frontend/src/decisiones.ts` (`pasosDe`, paso «Clasificación») y `backend/mdr/motor/analisis.py`
  (`aviso_compromiso`, formato de la hora)
- Probar: `frontend/src/datos.test.ts`, `frontend/src/decisiones.test.ts`, `frontend/src/components/Dashboard.test.tsx`,
  `frontend/src/components/Aprobaciones.test.tsx`, `backend/tests/test_compromisos.py`

**Interfaces:**
- `riesgoEquipo(nodo: { nombre; criticidad?; actividad?; compromiso?: { estado: string } | null }, eventos)`:
  con `compromiso.estado` en `posiblemente_comprometido` / `en_investigacion` suma 60 puntos y el factor
  «equipo posiblemente comprometido»; en `vigilancia` suma 30 y «en vigilancia post-remediación».
- **Visto en la maqueta del 14/12:** con D1, el ataque contra un equipo comprometido se contiene solo y no
  pasa por Aprobaciones, así que el aviso tiene que verse en Decisiones: `pasosDe` añade al texto del paso
  «Clasificación» ` · <det.compromiso_contexto.texto>` cuando existe (una línea más en el detalle, como se
  aprobó el 25/11). Y `aviso_compromiso` escribe la hora como `desde HH:MM` (salía el ISO crudo
  `2026-12-14T09:10:09-0600`).

- [ ] **Paso 1: pruebas que fallan:**
  - `decisiones.test.ts` › `pasosDe(d, det)` con `det.compromiso_contexto.texto = "El activo web-banking ya figura como posiblemente comprometido desde 09:10 — valorar AISLAR_NODO"`
    → el paso «Clasificación» contiene ese texto; sin `compromiso_contexto`, el texto no cambia.
  - `test_aviso_lleva_la_hora_corta`: `analisis.aviso_compromiso({"activo_comprometido": {"activo": "web-banking", "estado": "posiblemente_comprometido", "desde": "2026-12-14T09:10:09-0600"}}, "vp_intento_acceso", "BLOQUEAR_IP")["texto"]`
    contiene `desde 09:10` y no contiene `2026-12-14T`.
  - `riesgoEquipo` de un nodo sin ataques recibidos y `compromiso: {estado: "posiblemente_comprometido"}`
    → nivel `"alto"` o superior y el factor en la lista; con `vigilancia` → al menos `"medio"`.
  - Una fila de Aprobaciones con `p.compromiso` no contiene el texto «comprometido»; el inspector sí
    contiene «Contexto de post-explotación activo».
  - «Equipos más atacados» no contiene «comprometido» aunque el equipo lo esté.
- [ ] **Paso 2:** ejecutarlas. Esperado: FAIL.
- [ ] **Paso 3:** aplicar los cambios.
- [ ] **Paso 4:** frontend en verde; `npm run build`.
- [ ] **Paso 5:** commit `fix(visor): compromiso solo en detalles, mapa y Te toca; riesgo coherente`.

Referencia visual de esta tarea y de la 2: maqueta del 14/12 (capturas reales con los cambios aplicados en una
copia desechable), artefacto «Equipos comprometidos: antes y después del plan».

### Task 8 (tarea): medir el sobrecoste (RNF-C05)

**Ficheros:** ninguno del repo (script de medida en el scratchpad).

- [ ] **Paso 1:** con un `compromisos.json` de 20 equipos marcados, medir
  `stream.perfil_con_vigilancia(PERFIL, None, ruta)` 1000 veces con `time.perf_counter`.
  Esperado: < 5 ms de media.
- [ ] **Paso 2:** solo si no se cumple, cachear `compromisos.cargar` por `(ruta, st_mtime_ns)` (como
  `tablero._registros_cacheados`), con una prueba de que un cambio en el fichero se ve en la siguiente
  llamada. Commit `perf(compromisos): cachear el estado por mtime`.
- [ ] **Paso 3:** anotar la cifra en el CHANGELOG (tarea 10).

### Task 9 (tarea): validación en vivo en el banco

**Requisito previo:** contenedores del banco arriba (`sh lab/banco/banco.sh status`).

- [ ] **Paso 1:** `cd frontend && npm run build`; `sh lab/banco/reiniciar.sh`. Recargar la consola.
- [ ] **Paso 2: integridad de fichero en `middleware`** (en el menú de `sh lab/banco/banco.sh atacar`,
  el ataque FIM, o `demo.ataque_integridad_fichero("middleware")`). Esperado: en la terminal «⚠ Equipo
  marcado como posiblemente comprometido: middleware»; en Red, anillo rojo y ficha con el bloque; en
  «Te toca», el grupo nuevo.
- [ ] **Paso 3: caso K1** (`middleware` contra `core-db`). Esperado: la decisión sube +1 de prioridad,
  lleva `compromiso_contexto` del origen y **no** se retiene más de lo que retiene sin compromiso; el
  detalle de Aprobaciones muestra la banda.
- [ ] **Paso 4: D1 contra `web-banking` sin compromiso y luego con `web-banking` marcado a mano.**
  Esperado: en ambos casos el bloqueo es automático (D1); el segundo lleva «valorar AISLAR_NODO».
- [ ] **Paso 5: cifras.** «Decisiones hoy» y `/api/metricas` → `total` igual al número de decisiones
  reales; Trazas muestra «Compromiso de equipo» como registro del sistema; `/api/verificar` → `ok`.
- [ ] **Paso 6: reinicio** (`sh lab/banco/reiniciar.sh`) con `middleware` marcado y repetir K1: el
  contexto aparece desde la primera alerta.
- [ ] **Paso 7: remediación.** Registrar «Erradicado» de `middleware` con OBS_PROCESOS (24 h) → anillo
  amarillo discontinuo; repetir el FIM → «REAPERTURA de compromiso». Comprobar que con rol analista los
  botones no aparecen.
- [ ] **Paso 8:** `sh lab/banco/banco.sh restaurar`. Guardar capturas de Red, Panel y Aprobaciones para
  la documentación.

### Task 10 (tarea): documentación

**Ficheros:**
- Modificar: `CHANGELOG.md` (`[Sin publicar]`: «Añadido» y «Cambiado», con el interruptor, la cifra de la
  tarea 8 y las pruebas nuevas)
- Modificar: `docs/07-fase7-documentacion-e-informe-final/referencia-api.md` (`GET` y `POST
  /api/compromisos`: cuerpo, roles, 400/403/409)
- Modificar: `docs/07-fase7-documentacion-e-informe-final/manual-de-usuario.md` (cómo se ve un equipo
  comprometido y cómo se cierra, con las capturas de la tarea 9)
- Modificar: `docs/07-fase7-documentacion-e-informe-final/guia-de-operacion.md` (interruptor y fichero
  `compromisos.json`)
- Modificar: `docs/05-fase5-implementacion-del-prototipo/diseno-correlacion-ampliada.md` (en la tabla de
  decisiones: cómo quedó la Parte 2 y que la respuesta lateral con AISLAR_NODO queda pendiente, D8)
- Modificar: `MEJORAS-FUTURAS.md` (§1: «integrado en `main`», con las diferencias D1–D9) y `README.md`
  (conteos de pruebas)

- [ ] **Paso 1:** redactar los cambios.
- [ ] **Paso 2:** regenerar los PDF de los manuales si el usuario lo pide
  (`CHROME=~/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome sh docs/07-fase7-documentacion-e-informe-final/generar-pdf/generar.sh`).
- [ ] **Paso 3:** suites completas en verde una última vez.
- [ ] **Paso 4:** commit `docs(compromisos): CHANGELOG, API, manuales y diseno`. **No hacer push** sin
  permiso del usuario.

## Fuera de este plan

- Respuesta lateral del diseño del 25/11 (acción AISLAR_NODO del origen, `compromiso.atacado`,
  alternativa «Solo bloquear su IP» con `accion_elegida`): plan siguiente (D8).
- Ejecutar de verdad OBS_PROCESOS / OBS_CONEXIONES / OBS_PUERTOS desde la ficha: hoy se **declaran**.
- Bloque en Incidentes (D9) y las partes 1 y 3 de la correlación ampliada.

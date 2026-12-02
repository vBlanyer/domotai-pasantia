# Cadena del origen — plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: superpowers:subagent-driven-development (recomendada) o
> superpowers:executing-plans para ejecutarlo tarea a tarea. Los pasos usan casillas (`- [ ]`).

**Objetivo:** que el MDR en vivo reconozca las fases de un mismo origen (reconocimiento → fuerza bruta →
acceso) y lo diga en la decisión, subiendo la prioridad sin retener ninguna contención.

**Arquitectura:** camino A del diseño. Un correlador puro (`motor/correlacion.CadenaOrigen`) recuerda las
fases por IP de origen a partir de las decisiones que se escriben en la traza, y anota la alerta que llega
(`alerta["cadena"]`). El motor sube la prioridad y añade una frase a la justificación; la decisión lleva el
campo `cadena`. El visor lo enseña en el detalle de Aprobaciones y de Decisiones, sin tocar las listas.

**Tecnología:** Python 3 (unittest), React + TypeScript + zod (vitest).

**Spec:** [diseno-correlacion-ampliada.md](diseno-correlacion-ampliada.md), parte 1 y «Mecanismo común».

## Restricciones globales

- Rama `feat/correlacion-cadena` desde `main`. Commits terminados en
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Push solo con permiso del usuario.
- **No relajar nunca y no retener:** la cadena solo puede subir `prioridad` (tope 4). `accion_final`,
  `requiere_humano` y `resultado_filtro` quedan idénticos con y sin cadena.
- Ventana 24 h (`VENTANA_CADENA_S = 86400`), con el reloj de las propias alertas (`rafaga._instante`).
- Nunca se encadena la IP de gestión del perfil (`ip_gestion`).
- Interruptor `TRIAJE_CORRELACION_CADENA`: encendido por defecto; `0` apaga.
- Capas: `motor/` puro (sin I/O ni imports de `servicio/`); el estado vive en el daemon (`servicio/stream`).
- Cifras canónicas intactas: las suites de `evaluacion/tests` (70), `lab/dataset/tests` (40) y
  `lab/banco/tests` (196) siguen en verde sin cambios.
- Consola con cambios mínimos: **sin** etiquetas en las listas, filtros ni cifras nuevas. Solo el bloque
  del detalle en Aprobaciones y dos líneas en el detalle de Decisiones.
- Textos de la consola en español; nunca «espera a un analista aunque la política permita automática».

## Foco de revisión

1. Origen = `ip_gestion` del perfil → nunca hay cadena (prueba en la tarea 1).
2. Una decisión que pasa de `pendiente` a resuelta (mismo `id_decision`) cuenta como **una** fase y su
   desenlace se actualiza (tarea 1).
3. Tras reiniciar con decisiones de hace más de 24 h, no aparece ninguna cadena (tareas 1 y 3).
4. Una fase reclasificada por el analista como falso positivo no cuenta para la cadena (tarea 1).
5. Muchas IPs rotadas → la memoria no crece sin límite (tarea 1).

---

### Tarea 1: el correlador `CadenaOrigen`

**Ficheros:**
- Modificar: `prototipo/motor/correlacion.py` (añadir; no tocar `LoginTrasFuerzaBruta`)
- Pruebas: `prototipo/tests/test_correlacion.py` (clase nueva `TestCadenaOrigen`)

**Interfaces:**
- Produce:
  - `VENTANA_CADENA_S = 86400`
  - `FASE_DE_FAMILIA = {"reconocimiento": "reconocimiento", "acceso_credenciales": "fuerza_bruta", "acceso_consumado": "acceso"}`
  - `fase_de_registro(reg: dict) -> tuple[str, dict] | None`: para registros `tipo` `"decision"` (o sin
    tipo) y `"pendiente"`. Devuelve `(origen_ip, fase)` con
    `fase = {"fase", "hora", "id_decision", "activo", "desenlace"}`, o `None` si no es de una familia de
    `FASE_DE_FAMILIA` o no tiene origen. La familia sale de `reg["contexto"]["familia"]` (decisión) o de
    `reg["restaurar"]["alerta"]["familia"]` (pendiente); el origen, de `contexto.origen_ip` o
    `reg["origen_ip"]`; la hora, de `reg["timestamp"]`.
  - Valores de `desenlace`: `"pendiente"` (registro pendiente); `"falso_positivo"` (`clase_reclasificada`
    empieza por `fp_`); `"rechazada"` (`veredicto_humano == "rechazar"`); `"contenida"`
    (`ejecucion.exito` y `verificacion.verificado`, o `escalada.resultado == "mitigado"`);
    `"sin_accion"` (sin `accion_final`); `"fallida"` (el resto).
  - `class CadenaOrigen(ventana_s=VENTANA_CADENA_S, excluir=(), max_origenes=MAX_ORIGENES)`:
    - `observar(origen: str, fase: dict) -> None`: guarda la fase y sustituye la de igual `id_decision`.
    - `anotar(alerta: dict) -> bool`: si se aplica una regla, añade `alerta["cadena"]` y devuelve `True`.
    - `desde_registros(cls, registros, excluir=()) -> CadenaOrigen` (classmethod).
    - `__len__`: número de orígenes recordados.
  - Forma de `alerta["cadena"]`:
    `{"regla": "reconocimiento→fuerza_bruta" | "fuerza_bruta→acceso", "fase_actual": str,
    "fase_avanzada": bool, "fases": [fase, …]}`. `fases` lleva las previas, la última de cada tipo,
    ordenadas por hora.

**Reglas de `anotar`:**
- La fase actual sale de `FASE_DE_FAMILIA[alerta["familia"]]`.
- Previas: las de ese origen con hora **anterior** a la alerta, dentro de la ventana y sin desenlace
  `falso_positivo`.
- `fuerza_bruta` con una previa `reconocimiento` → `"reconocimiento→fuerza_bruta"`.
- `acceso` con una previa `fuerza_bruta` → `"fuerza_bruta→acceso"` y `fase_avanzada: True`.
- No hace nada con un origen en `excluir`, una alerta sin hora u origen, o una familia fuera de
  `FASE_DE_FAMILIA`.

- [ ] **Paso 1: escribir las pruebas (rojo)** en `TestCadenaOrigen`:
  - `test_reconocimiento_y_despues_fuerza_bruta`: regla `"reconocimiento→fuerza_bruta"`,
    `fase_avanzada` False y `[f["fase"] for f in cadena["fases"]] == ["reconocimiento"]`.
  - `test_fuerza_bruta_y_despues_acceso_es_fase_avanzada`: con reconocimiento y fuerza bruta previas,
    regla `"fuerza_bruta→acceso"`, `fase_avanzada` True y fases `["reconocimiento", "fuerza_bruta"]`.
  - `test_una_fase_suelta_no_es_cadena`: solo fuerza bruta, y acceso sin fuerza bruta previa → `False` y
    sin la clave `cadena`.
  - `test_fuera_de_la_ventana_no_cuenta`: previa de hace 24 h + 1 s → `False`.
  - `test_la_ip_de_gestion_nunca_se_encadena`: `excluir={"10.100.0.10"}` → `False`.
  - `test_pendiente_y_luego_resuelta_es_una_sola_fase`: `observar` dos veces con el mismo `id_decision`
    (`pendiente` y luego `contenida`) → una fase, con desenlace `"contenida"`.
  - `test_reclasificada_como_falso_positivo_no_cuenta`.
  - `test_fase_de_registro` con un registro `decision` real (fixture inline, `contexto.familia` y
    `ejecucion`/`verificacion`), con un `pendiente` (`restaurar.alerta.familia`) y con uno sin origen
    (`None`).
  - `test_desde_registros_reconstruye`.
  - `test_la_memoria_no_crece_sin_limite`: `max_origenes=50`, 500 orígenes → `len ≤ 50`.
- [ ] **Paso 2:** `python3 -m unittest prototipo.tests.test_correlacion -k Cadena` → falla por `AttributeError`.
- [ ] **Paso 3:** implementar en `motor/correlacion.py` con un `OrderedDict` por origen (como
  `LoginTrasFuerzaBruta`). Las horas se comparan con `rafaga._instante({"timestamp": hora})`.
- [ ] **Paso 4:** la misma orden → OK.
- [ ] **Paso 5:** commit `feat(correlacion): CadenaOrigen recuerda las fases de cada origen`.

### Tarea 2: el motor sube la prioridad y lo dice

**Ficheros:**
- Modificar: `prototipo/motor/correlacion.py`, `prototipo/motor/triaje.py`, `prototipo/servicio/traza.py`
- Pruebas: `prototipo/tests/test_correlacion.py` (clase `TestEndurecerPorCadena`)

**Interfaces:**
- Consume: `alerta["cadena"]` (tarea 1).
- Produce:
  - `endurecer_prioridad(prioridad: int, alerta: dict) -> int`: con `"reconocimiento→fuerza_bruta"`,
    `min(4, prioridad + 1)`; con `"fuerza_bruta→acceso"`, `4`; si no, la misma. **Nunca menor** que la de
    entrada.
  - `frases(alerta: dict) -> list[str]`: la frase de `correlacion` (la que ya existe) y la de la cadena.
    - Cadena: `"Forma parte de una cadena del mismo origen: reconocimiento → fuerza bruta."`
    - Fase avanzada: `"Fase avanzada: el atacante ya entró (fuerza bruta → acceso consumado)."` y, si
      hubo reconocimiento, `"… (reconocimiento → fuerza bruta → acceso consumado)."`.
  - En la decisión, el campo `cadena` = `alerta["cadena"]` más `"prioridad_antes": int`, solo si existe
    (en `traza.construir`, como `correlacion`).
- En `triaje.procesar`: `analisis_out["prioridad"] = endurecer_prioridad(...)`, y las frases se insertan
  antes de la marca de origen del texto, como hoy hace la de `correlacion` (refactor: ambas pasan por
  `frases()`).

- [ ] **Paso 1: pruebas (rojo):**
  - `test_sube_uno_con_reconocimiento_y_fuerza_bruta` (P2 → P3).
  - `test_fase_avanzada_es_prioridad_4`.
  - `test_nunca_baja`: con P4 de entrada y regla R1, sigue en 4.
  - `test_no_retiene_ni_cambia_la_accion`: `lazo.decidir_incidente` con la misma alerta, con y sin
    `cadena`. `accion_final`, `requiere_humano` y `resultado_filtro` son iguales; `prioridad` es mayor o
    igual. Usar `alerta_vp.json` y `perfil.yml` de fixtures, con `familia` acceso_consumado.
  - `test_la_justificacion_lo_dice_antes_de_la_marca` (acaba en `[justificación de plantilla]`).
  - `test_login_y_cadena_juntos`: alerta con `correlacion` y `cadena` → las dos frases, en ese orden.
  - `test_la_decision_lleva_cadena_y_prioridad_antes`.
  - `test_sin_cadena_nada_cambia`: sin la clave `cadena` en la decisión.
- [ ] **Paso 2:** `python3 -m unittest prototipo.tests.test_correlacion` → falla.
- [ ] **Paso 3:** implementar.
- [ ] **Paso 4:** `python3 -m unittest discover -s prototipo/tests -t .` → OK. Las pruebas de correlación
  del 24/11 siguen en verde.
- [ ] **Paso 5:** commit `feat(correlacion): la cadena del origen sube la prioridad y lo dice`.

### Tarea 3: el daemon alimenta y usa la cadena

**Ficheros:**
- Modificar: `prototipo/servicio/stream.py` (`ejecutar`, `_al_llegar`, `escribir_traza`, `main`)
- Pruebas: `prototipo/tests/test_correlacion.py` (clase `TestCadenaEnElDaemon`)

**Interfaces:**
- Consume: `CadenaOrigen`, `fase_de_registro`, `desde_registros` (tarea 1).
- Produce: el kwarg `ejecutar(..., cadena_origen=None)`.
  - Si es `None` y `TRIAJE_CORRELACION_CADENA != "0"`, crea `CadenaOrigen(excluir={perfil.ip_gestion})`.
  - Con `"0"` no hay correlador, aunque se pase uno.
  - **No** usar el nombre `cadena`: ya es el escritor de la traza dentro de `ejecutar`.
- `_al_llegar`: después del correlador de login (que puede convertir la alerta en acceso_consumado),
  `cadena_origen.anotar(alerta)`.
- `escribir_traza(reg)`: después de escribir, `fase_de_registro(reg)` → `cadena_origen.observar(...)`.
- `main`: con el interruptor encendido, `CadenaOrigen.desde_registros(previos, excluir=…)` y lo pasa
  (junto a `memoria`).

- [ ] **Paso 1: pruebas (rojo)** con líneas crudas de Wazuh y `stream.ejecutar(..., ventana_agrupacion=0)`,
  como `TestEnElDaemon`. Secuencia: reconocimiento (grupo `recon`) desde 198.51.100.10 en `t`, seis fallos
  5760 en `t+60`, login 5715 en `t+90`.
  - `test_la_secuencia_completa_deja_la_cadena_en_las_decisiones`: la decisión de fuerza bruta lleva la
    regla R1; la de acceso consumado, R2, `fase_avanzada` y prioridad 4.
  - `test_mismo_desenlace_con_y_sin_cadena`: con `TRIAJE_CORRELACION_CADENA=0`, la acción, el
    `requiere_humano` y el resultado del filtro de cada decisión son los mismos.
  - `test_se_puede_apagar`: con `=0`, ninguna decisión lleva `cadena`.
  - `test_tras_reiniciar_se_reconstruye_desde_la_traza`: una segunda ejecución solo con el login, con
    `cadena_origen=CadenaOrigen.desde_registros(registros de la primera)`, lleva R2.
  - `test_decisiones_de_hace_mas_de_24h_no_cuentan`.
- [ ] **Paso 2:** `python3 -m unittest prototipo.tests.test_correlacion -k Daemon` → falla.
- [ ] **Paso 3:** implementar.
- [ ] **Paso 4:** la suite completa del prototipo, más `evaluacion/tests`, `lab/dataset/tests` y
  `lab/banco/tests` → OK y con las mismas cuentas.
- [ ] **Paso 5:** commit `feat(correlacion): el daemon recuerda la cadena de cada origen y la reconstruye al arrancar`.

### Tarea 4: Aprobaciones — bloque «Cadena de este origen»

**Ficheros:**
- Modificar: `prototipo/servicio/tablero.py` (`_vista_pendiente` añade `"cadena": dec.get("cadena")`),
  `visor/src/api.ts` (`CadenaSchema`, `PendienteSchema.cadena` y el esquema del detalle de traza con `cadena`)
- Crear: `visor/src/cadena.ts` (`etiquetaFase`, `textoDesenlace`, `lineaCadena`),
  `visor/src/components/BloqueCadena.tsx`
- Modificar: `visor/src/components/Aprobaciones.tsx` (el inspector, después de «Si apruebas»)
- Pruebas: `prototipo/tests/test_tablero.py` (la vista pendiente lleva `cadena`), `visor/src/cadena.test.ts`,
  `visor/src/components/Aprobaciones.test.tsx`

**Interfaces:**
- `CadenaSchema = z.object({ regla: z.string(), fase_actual: z.string(), fase_avanzada: z.boolean(),
  prioridad_antes: z.number().nullable().optional(), fases: z.array(z.object({ fase: z.string(),
  hora: z.string().nullable().optional(), id_decision: z.string().nullable().optional(),
  activo: z.string().nullable().optional(), desenlace: z.string().nullable().optional() })) })`
- `etiquetaFase`: `reconocimiento` → «Reconocimiento», `fuerza_bruta` → «Fuerza bruta», `acceso` →
  «Acceso consumado».
- `textoDesenlace`: `contenida` → «contenida», `pendiente` → «espera a un analista», `rechazada` →
  «rechazada por el analista», `sin_accion` → «sin acción», `fallida` → «contención fallida».
- `lineaCadena(c)`: «reconocimiento 19:18 → fuerza bruta 19:20 → acceso consumado 19:21 · fase
  avanzada» (horas locales HH:MM; la fase actual sin hora si no la hay).
- `BloqueCadena({ cadena, prioridad })` (mockup 1):
  - Título «Cadena de este origen · últimas 24 h».
  - Aviso rojo si `fase_avanzada`: «**Fase avanzada: el atacante ya entró.** Prioridad subida de
    P{antes} a P{prioridad}.»
  - Si no, aviso ámbar: «Forma parte de una cadena del mismo origen. Prioridad subida de P{antes} a
    P{prioridad}.»
  - Línea de tiempo con cada fase (hora, «{fase} contra {activo}», desenlace) y la actual en rojo, «esta
    decisión».

- [ ] **Paso 1: pruebas (rojo):**
  - Backend: `_vista_pendiente` con una decisión con `cadena` la devuelve; sin ella, `None`.
  - `cadena.test.ts`: `lineaCadena` con dos fases y fase avanzada; `textoDesenlace("pendiente")`.
  - `Aprobaciones.test.tsx`:
    - «con cadena, el inspector enseña "Cadena de este origen" y "Fase avanzada: el atacante ya entró"»;
    - «sin cadena no hay bloque»;
    - «la lista no cambia: ni etiqueta ni filtro "Correlacionadas"».
- [ ] **Paso 2:** ejecutar las tres (`python3 -m unittest prototipo.tests.test_tablero`; `npx vitest run`
  en `visor/` sobre esos ficheros) → fallan.
- [ ] **Paso 3:** implementar.
- [ ] **Paso 4:** las mismas pruebas, `npx tsc -b` y la suite completa del visor → OK.
- [ ] **Paso 5:** commit `feat(visor): la cadena del origen en el detalle de Aprobaciones`.

### Tarea 5: Decisiones — dos líneas en el detalle

**Ficheros:**
- Modificar: `visor/src/decisiones.ts` (`pasosDe`: el paso «Clasificación» añade a su `texto`, con
  `detalle.cadena`, « · forma parte de una cadena del mismo origen: {fases → actual}»),
  `visor/src/components/BloqueOrigen.tsx` (prop opcional `cadena?: Cadena | null`: con ella, encima de «Lo
  que ya pasó con este origen», la línea «**Cadena:** {lineaCadena}» en rojo suave),
  `visor/src/components/Decisiones.tsx` (`InspectorDecision` pasa `detalle?.cadena` a `BloqueOrigen`;
  Aprobaciones **no** se lo pasa)
- Pruebas: `visor/src/decisiones.test.ts`, `visor/src/components/Decisiones.test.tsx`

- [ ] **Paso 1: pruebas (rojo):**
  - `pasosDe` con un detalle con cadena → el texto de «Clasificación» contiene «cadena del mismo origen».
  - En Decisiones, con cadena se ve «Cadena:» y la línea; sin cadena, no.
  - La fila de la lista es idéntica con y sin cadena (mismo texto).
- [ ] **Paso 2:** `npx vitest run src/decisiones.test.ts src/components/Decisiones.test.tsx` → falla.
- [ ] **Paso 3:** implementar.
- [ ] **Paso 4:** la suite completa del visor, `npx tsc -b` y `npm run build` → OK.
- [ ] **Paso 5:** commit `feat(visor): la cadena del origen en el detalle de Decisiones`.

### Tarea 6: comprobación con alertas reales, documentación y cierre

**Ficheros:**
- Modificar: `documentacion/07-fase7-documentacion-e-informe-final/manual-de-usuario.md` y
  `manual-de-produccion.md`:
  - Anexo de familias: un párrafo «Cadena del origen» después del de «Acceso consumado que el SIEM no
    marca».
  - Producción: la fila `TRIAJE_CORRELACION_CADENA` en la tabla de `triaje.env`.
  - Usuario: en Aprobaciones y Decisiones, una frase sobre el bloque y las líneas.
- Modificar: los PDF regenerados y `CHANGELOG.md` (en la sección «Añadido» existente de «Sin publicar»).

- [ ] **Paso 1: reproducción con alertas reales.**
  - Fuente: las alertas de Wazuh de una secuencia del banco: reconocimiento, fuerza bruta y acceso del
    mismo origen; vale la del 24/11, 19:20–19:22, más un reconocimiento previo de esa IP si existe en
    `alerts.json`.
  - Ejecución: `stream.ejecutar` con `run/banco-nuevo/perfil.yml`, la política y `lazo._EjecutorAuto()`
    (sin tocar equipos).
  - Esperado: la decisión del acceso lleva `cadena` con `fase_avanzada`, prioridad 4 y la misma acción que
    sin cadena.
- [ ] **Paso 2: en vivo, solo con permiso del usuario** (hay que reiniciar su MDR de `mdr-nuevo`).
  - Con `banco.sh atacar`, desde la misma IP: reconocimiento, fuerza bruta y acceso consumado, con más
    de 60 s entre la fuerza bruta de otro ataque y esta.
  - En la consola: el bloque en Aprobaciones o Decisiones.
- [ ] **Paso 3:** documentación y PDF:
  `cd documentacion/07-fase7-documentacion-e-informe-final && CHROME=/home/pc/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome sh generar-pdf/generar.sh`.
- [ ] **Paso 4:** suites completas (prototipo, evaluación, dataset, banco y visor) → OK.
- [ ] **Paso 5:** commit `docs: la cadena del origen en los manuales y el CHANGELOG`.

# Mejoras del RAG — plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** que el RAG recupere primero la ficha correcta, cubra las 10 familias y alimente un prompt correcto, para que el modelo (Pepo o local) justifique mejor, medido antes y después.

**Architecture:** recuperación por cupos en `mdr/explicacion/rag.py` (ficha MITRE exacta + mapeo de la familia + coseno de relleno), consulta agéntica limpia y solo cuando no hay ficha exacta, prompt del justificador corregido en `justificador_llm.py`, corpus ampliado con el extractor de ATT&CK y fichas curadas, banco de evaluación de 10 familias y el Asistente IA con fichas de referencia.

**Tech Stack:** Python 3 stdlib + PyYAML, unittest; embedder local `bge-m3` (llama-server en 8082) para reindexar y medir; Pepo (VPN) opcional para la medición con modelo.

**Spec:** `docs/05-fase5-implementacion-del-prototipo/diseno-mejoras-rag.md`

## Global Constraints

- La decisión no cambia: clase, acción, `requiere_humano` y las métricas canónicas (P 0,931 · R 0,667 · F1 0,777 · FP 0,038, n=417) idénticas; la suite de evaluación lo vigila.
- Sin dependencias nuevas (stdlib + PyYAML). Sin BM25 ni reordenador en esta ronda.
- Solo campos estructurados en consultas y prompts (RNF-08): nunca `evento_crudo`/`full_log`.
- Reproducible (RNF-03): los cupos son deterministas; con el mismo índice y la misma alerta, los mismos pasajes.
- Degradar, nunca fallar (RNF-09): sin índice, sin embedder o sin modelo, el comportamiento es el de hoy (plantilla o consulta fija).
- No inventar identificadores: fichas MITRE solo vía `extraer_attack.py` desde `enterprise-attack.json`; todo ID D3FEND comprobado en d3fend.mitre.org antes de añadirlo.
- Capas: `explicacion` puede importar de `motor`; `servicio` de `explicacion` (test_arquitectura).
- Suites desde la raíz con `PYTHONPATH=.:backend`: backend `python3 -m unittest discover -s backend/tests` (hoy 1866 OK), evaluación `python3 -m unittest discover -s evaluacion/tests` (71), banco `python3 -m unittest discover -s lab/banco/tests` (196).
- Commits en español, terminados en `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, mensaje en fichero y `git commit -F`. Sin push sin permiso.
- Reindexar: `PYTHONPATH=.:backend python3 -m mdr.explicacion.rag --indexar` con el embedder arrancado (`sh lab/scripts/llm-server.sh --embedder`).

## Review Focus

1. **Alerta sin técnica MITRE** (telnet 5602 llega con `mitre: []`): los cupos no fallan; sale el mapeo de la familia y el relleno por coseno, y la consulta agéntica sí se intenta (no hay ficha exacta). Prueba en la tarea 2.
2. **Técnica sin ficha propia pero con padre** (T1110.002 → `mitre-T1110`) **y técnica desconocida** (T9999): el padre ocupa el cupo; la desconocida deja el cupo al coseno. Prueba en la tarea 2.
3. **Familia ausente o no registrada** (`familia: None`): sin cupo de mapeo, sin error. Prueba en la tarea 2.
4. **Clase sin amenaza cuya ficha de descarte no está en el índice:** devuelve `[]` (la justificación cae a la plantilla), no lanza. Prueba en la tarea 2.
5. **Pasajes con técnicas de la alerta o padres suyas:** la neutralización solo sustituye las ajenas; T1110 se conserva si la alerta trae T1110.001. Prueba en la tarea 4.

---

### Task 1: Banco del RAG de 10 familias y medición inicial

**Files:**
- Modify: `evaluacion/simulaciones/ataques.jsonl` (de 16 a 43 líneas)
- Modify: `evaluacion/simular_ataques_rag.py` (`_recuperar_ids_fijo`, `_recuperar_ids_agentico`, `main`)
- Modify: `evaluacion/tests/test_simular_ataques_rag.py`
- Create: `evaluacion/resultados/rag-agentico-modelos/AAAA-MM-DD-antes-fija.md` (y `-antes-pepo.md` si hay VPN)

**Interfaces:**
- Produces: alertas del banco con campo opcional `clase` (por defecto `vp_intento_acceso`); `esperado` = ids de ficha. Las tareas 2–7 lo usan para medir.

- [ ] **Step 1: Cambiar las pruebas del banco (rojo)**

```python
def test_carga_43_alertas_de_10_familias_y_3_descartes(self):
    alertas = sim.cargar_simulaciones(RUTA)
    self.assertEqual(len(alertas), 43)
    amenazas = [a for a in alertas if not a.get("clase", "").startswith(("fp_", "no_soportada"))]
    c = Counter(a["familia"] for a in amenazas)
    self.assertEqual(len(c), 10)
    self.assertTrue(all(v >= 4 for v in c.values()))
    self.assertEqual(c["reconocimiento"], 5); self.assertEqual(c["servicio_expuesto"], 5)

def test_las_de_host_llegan_sin_ip(self):
    for a in sim.cargar_simulaciones(RUTA):
        if a["familia"] in ("integridad_fichero", "malware", "abuso_de_cuenta"):
            self.assertIsNone(a["origen_ip"])

def test_cada_alerta_espera_su_ficha_y_tiene_campos_criticos(self):
    from mdr.explicacion.rag import FICHA_DESCARTE
    for a in sim.cargar_simulaciones(RUTA):
        clase = a.get("clase", "vp_intento_acceso")
        if clase in FICHA_DESCARTE:
            self.assertEqual(a["esperado"], [FICHA_DESCARTE[clase]])
        else:
            self.assertIn(f"mapeo-{a['familia']}", a["esperado"])
        for campo in ("regla_id", "servicio", "activo"):
            self.assertTrue(a.get(campo))
        self.assertIsInstance(a.get("mitre"), list)
```

Sustituyen a `test_carga_16_alertas_de_4_familias` y a `test_cada_alerta_espera_su_mapeo_y_tiene_campos_criticos`; `test_los_casos_reales_…` queda igual.

- [ ] **Step 2: Ejecutar y ver el rojo**

Run: `PYTHONPATH=.:backend python3 -m unittest discover -s evaluacion/tests -p test_simular_ataques_rag.py`
Expected: FAIL (16 alertas, 4 familias).

- [ ] **Step 3: Ampliar `ataques.jsonl`**

24 alertas nuevas, 4 por familia: `abuso_de_cuenta` (regla 5902, T1136/T1098/T1548, `origen_ip: null`, `clase: vp_abuso_cuenta`), `integridad_fichero` (100400, T1565/T1070, null, `vp_integridad`), `denegacion_servicio` (100500, T1498/T1499, con IP, `vp_denegacion_servicio`), `acceso_consumado` (100600, T1078/T1021, con IP, `vp_acceso_consumado`), `exfiltracion` (100700, T1071/T1041, con IP, `vp_exfiltracion`), `malware` (100800, T1014/T1486, null, `vp_malware`). `esperado` = `["mitre-<técnica principal>", "mapeo-<familia>"]`; activos del banco (web-banking, middleware, core-db…). Más 3 de descarte: una por clase de `FICHA_DESCARTE`, con `clase` y `esperado: [ficha]`. Mismo formato que las líneas actuales; ids `sim-<familia abreviada>-NN`.

- [ ] **Step 4: Pasar la clase al recuperador y al justificador**

En `_recuperar_ids_fijo` y `_recuperar_ids_agentico`, `clase=a.get("clase")` en `consultar_conocimiento`; en `main`, `_justificar` usa `a.get("clase", "vp_intento_acceso")`.

- [ ] **Step 5: Ejecutar las pruebas del banco**

Run: `PYTHONPATH=.:backend python3 -m unittest discover -s evaluacion/tests`
Expected: OK (71 + las nuevas, menos las sustituidas).

- [ ] **Step 6: Medición inicial con el código de hoy**

Con el embedder arrancado: `PYTHONPATH=.:backend python3 -m evaluacion.simular_ataques_rag --salida-dir /tmp/rag-antes` y copiar el informe a `evaluacion/resultados/rag-agentico-modelos/AAAA-MM-DD-antes-fija.md` (la columna «Fija» es la referencia). Con Pepo disponible (`set -a; . ./.env.pepo; set +a`), repetir con `--con-sintesis --plazo 120` hacia `-antes-pepo.md`.
Expected: las alertas de las familias nuevas sin acierto (sus mapeos y fichas MITRE aún no existen): es la línea base honesta.

- [ ] **Step 7: Commit** — `test(rag): banco del RAG de 10 familias y medición inicial`

---

### Task 2: Recuperación por cupos anclados

**Files:**
- Modify: `backend/mdr/explicacion/rag.py` (`indexar`, `EXCLUIR_CONOCIMIENTO`, `consultar_conocimiento`; nuevas `texto_indexable`, `fichas_ancladas`, `recuperar_por_cupos`)
- Modify: `backend/mdr/corpus/indice.json` (reindexado)
- Test: `backend/tests/test_rag.py`

**Interfaces:**
- Produces:
  - `texto_indexable(ficha: dict) -> str` = `f"{titulo}. {texto}"` (lo que se embebe).
  - `fichas_ancladas(alerta: dict, clase: str | None, idx: list[dict]) -> list[dict]` — amenaza: [`mitre-<T>` de la primera técnica de la alerta con ficha en `idx`, o `mitre-<padre>`] + [`mapeo-<familia>` si está en `idx`]; sin amenaza: [`FICHA_DESCARTE[clase]`] si está en `idx`, si no `[]`.
  - `recuperar_por_cupos(consulta: str, alerta: dict, clase: str | None, idx: list[dict], embedder, k: int = 3) -> list[dict]` — ancladas primero; si `clase` es sin amenaza, devuelve solo las ancladas; si no, rellena hasta k por coseno sin repetir, poniendo la D3FEND mejor puntuada antes que cualquier otro tipo del relleno.
  - `consultar_conocimiento(...)` devuelve además `"anclada": bool` (hubo ficha MITRE exacta o padre).
  - `EXCLUIR_CONOCIMIENTO = ("regla", "vuln", "guia")`.

- [ ] **Step 1: Pruebas en rojo** (índice falso de 6 fichas: `mitre-T1110`, `mitre-T1046`, `mapeo-acceso_credenciales`, `d3fend-D3-AL`, `descarte-origen-legitimo`, `vuln-objetivo-ssh`; embedder falso que puntúa más alto a `mitre-T1046`)

```python
def test_la_tecnica_exacta_va_primero_aunque_el_coseno_prefiera_otra(self):
    r = rag.consultar_conocimiento({"mitre": ["T1110"], "familia": "acceso_credenciales", "servicio": "ssh"},
                                   idx, emb, k=3)
    self.assertEqual([p["id"] for p in r["pasajes"]][:2], ["mitre-T1110", "mapeo-acceso_credenciales"])
    self.assertTrue(r["anclada"])

def test_subtecnica_sin_ficha_usa_la_del_padre(self):        # T1110.002 -> mitre-T1110
def test_tecnica_desconocida_deja_el_cupo_al_coseno(self):     # T9999: anclada False, sin error
def test_alerta_sin_mitre_ni_familia_no_falla(self):           # mitre [], familia None -> solo coseno
def test_el_relleno_prefiere_una_d3fend(self):                 # 3.º pasaje = d3fend-D3-AL
def test_un_descarte_devuelve_solo_su_ficha(self):             # clase fp_actividad_legitima -> ["descarte-origen-legitimo"]
def test_descarte_sin_su_ficha_en_el_indice_devuelve_vacio(self):
def test_las_fichas_vuln_no_entran_en_el_conocimiento(self):
def test_indexar_embebe_titulo_y_texto(self):                  # el embedder falso recibe "T. texto"
```

Ajustar las existentes que fijaban el orden por coseno puro (`test_con_generador_es_agentica_y_devuelve_pasajes`, `test_un_falso_positivo_recupera_la_ficha_de_descarte`) al nuevo contrato, sin perder lo que vigilan.

- [ ] **Step 2: Ver el rojo** — Run: `PYTHONPATH=.:backend python3 -m unittest discover -s backend/tests -p test_rag.py` · Expected: FAIL (funciones inexistentes).

- [ ] **Step 3: Implementar** las funciones de Interfaces en `rag.py`; `consultar_conocimiento` usa `recuperar_por_cupos` en vez de `recuperar` (que sigue existiendo para `--consulta`).

- [ ] **Step 4: Verde** — el mismo comando · Expected: OK.

- [ ] **Step 5: Reindexar y comprobar** — `PYTHONPATH=.:backend python3 -m mdr.explicacion.rag --indexar`; luego `discover -s backend/tests` completo · Expected: OK (incluido `test_rag_indice`).

- [ ] **Step 6: Commit** — `feat(rag): recuperación por cupos anclados a la técnica y la familia`

---

### Task 3: Consulta agéntica limpia y solo cuando hace falta

**Files:**
- Modify: `backend/mdr/explicacion/rag.py` (`_limpiar_consulta`, `consultar_conocimiento`)
- Test: `backend/tests/test_rag.py`

**Interfaces:**
- Consumes: `fichas_ancladas` (tarea 2).
- Produces: `consultar_conocimiento` solo llama a `consulta_agentica` si `generador` y no hay ficha MITRE anclada; si no, `agentica: False` y el modelo no se invoca.

- [ ] **Step 1: Pruebas en rojo**

```python
def test_limpiar_quita_markdown_y_cabeceras(self):
    self.assertEqual(rag._limpiar_consulta("**Análisis de la Alerta**\nfuerza bruta ssh"), "fuerza bruta ssh")
def test_limpiar_quita_operadores_y_campos(self):
    self.assertEqual(rag._limpiar_consulta("Búsqueda: `regla 5763 AND T1110 AND servicio ssh`"), "T1110 servicio ssh")
def test_limpiar_quita_rule_id_y_parentesis(self):
    self.assertEqual(rag._limpiar_consulta("rule_id:31164 AND mitre_technique:(T1055 OR T1190)"), "T1055 T1190")
def test_con_ficha_exacta_no_se_llama_al_modelo(self):
    llamadas = []
    rag.consultar_conocimiento(ALERTA_T1110, idx, emb, generador=lambda p: llamadas.append(p) or "x", k=3)
    self.assertEqual(llamadas, [])
def test_sin_ficha_exacta_si_se_llama_al_modelo(self):        # mitre [] -> una llamada, agentica True
```

Las existentes de `_limpiar_consulta` (preámbulo, una línea) siguen pasando.

- [ ] **Step 2: Ver el rojo** — el comando de la tarea 2 · Expected: FAIL.
- [ ] **Step 3: Implementar.** Una línea que estaba entera entre `**` o empieza por `#` se salta; después, en este orden, se eliminan los números de regla con su etiqueta (`(regla|rule_id|rule)[\s:]*\d+`), el prefijo `Búsqueda:`, las etiquetas `\w+:` que queden (p. ej. `mitre_technique:`), comillas invertidas, `**`, paréntesis y `AND/OR/NOT` como palabra; se colapsan espacios.
- [ ] **Step 4: Verde** · Expected: OK.
- [ ] **Step 5: Commit** — `feat(rag): consulta agéntica limpia y solo sin ficha exacta`

---

### Task 4: Prompt del justificador correcto

**Files:**
- Modify: `backend/mdr/explicacion/justificador_llm.py` (`construir_prompt`; nueva `neutralizar_tecnicas_ajenas`)
- Test: `backend/tests/test_justificador_llm.py`

**Interfaces:**
- Produces: `neutralizar_tecnicas_ajenas(texto: str, alerta: dict) -> str` — sustituye por `otra técnica` todo identificador `T\d{4}(\.\d{3})?` que no sea de la alerta ni padre de una suya (mismo criterio que `verificar_anclaje`).

- [ ] **Step 1: Pruebas en rojo**

Datos de prueba: `FIM = {"regla_id": "100400", "mitre": ["T1565", "T1070"], "familia": "integridad_fichero", "activo": "middleware", "servicio": "ossec-fim"}` y `ALERTA_SSH = {"regla_id": "5763", "mitre": ["T1110"], "familia": "acceso_credenciales", "origen_ip": "198.51.100.10", "activo": "web-banking", "servicio": "ssh"}`.

```python
def test_sin_ip_no_escribe_None_ni_exige_la_direccion(self):
    p = jl.construir_prompt({**FIM, "origen_ip": None}, {}, "vp_integridad")
    self.assertNotIn("None", p); self.assertNotIn("direccion de origen", p)
    self.assertIn("evento del propio host", p); self.assertIn("100400", p)
def test_siempre_pide_citar_la_regla(self):
    self.assertIn("cita la regla 5763", jl.construir_prompt(ALERTA_SSH, {}, "vp_intento_acceso"))
def test_lleva_el_contexto_de_compromiso(self):
    ctx = {"activo_comprometido": {"estado": "posiblemente_comprometido"}, "origen_legitimo_suspendido": True}
    p = jl.construir_prompt(ALERTA_SSH, ctx, "vp_intento_acceso")
    self.assertIn("posiblemente_comprometido", p); self.assertIn("AISLAR_NODO", p)
    self.assertIn("confianza de origen legitimo suspendida", p)
def test_neutraliza_solo_las_tecnicas_ajenas(self):
    a = {"mitre": ["T1110.001"]}
    self.assertEqual(jl.neutralizar_tecnicas_ajenas("T1110 y T1110.003 y T1046", a),
                     "T1110 y otra técnica y otra técnica")
def test_los_pasajes_entran_neutralizados(self):              # pasaje con T1046 -> "otra técnica" en el prompt
```

Las 69 pruebas actuales del fichero siguen pasando (ajustar solo la que fije literalmente «Menciona siempre la direccion de origen» para alertas con IP: con IP la frase se mantiene).

- [ ] **Step 2: Ver el rojo** — Run: `PYTHONPATH=.:backend python3 -m unittest discover -s backend/tests -p test_justificador_llm.py` · Expected: FAIL.
- [ ] **Step 3: Implementar.** Con IP: «Menciona siempre la direccion de origen y el activo afectado, y cita la regla {regla_id}.» Sin IP: datos «sin IP de origen (evento del propio host)» e instrucción «Menciona siempre el activo afectado y cita la regla {regla_id}.» El contexto de compromiso con las mismas tres señales y la misma redacción de fondo que `analisis.justificar`. Pasajes: `neutralizar_tecnicas_ajenas` sobre `p['texto']` (el título se deja).
- [ ] **Step 4: Verde y suite** — backend completo · Expected: OK.
- [ ] **Step 5: Commit** — `fix(justificador): prompt correcto sin IP, con la regla y el contexto de compromiso`

---

### Task 5: Corpus de las 10 familias

**Files:**
- Modify: `backend/mdr/explicacion/extraer_attack.py` (`TECNICAS_PERIMETRO`)
- Modify: `backend/mdr/corpus/curado.jsonl`, `backend/mdr/corpus/corpus.jsonl`, `backend/mdr/corpus/indice.json`
- Modify: `backend/mdr/explicacion/rag.py` (nueva `verificar_cobertura_familias`)
- Test: `backend/tests/test_rag.py`

**Interfaces:**
- Produces: `verificar_cobertura_familias(corpus: list | None = None, familias: dict | None = None) -> list[str]` — por cada familia de `familias.registro()`: falta `mapeo-<familia>`, o ninguna de sus técnicas (ni su padre) tiene `mitre-<T>`. Lista vacía si cuadra. Fichas de tipo `guia` disponibles para la tarea 6.

- [ ] **Step 1: Pruebas en rojo**

```python
def test_el_corpus_real_cubre_cada_familia(self):
    self.assertEqual(rag.verificar_cobertura_familias(), [])
def test_detecta_una_familia_sin_mapeo(self):
    self.assertIn("malware", " ".join(rag.verificar_cobertura_familias(corpus=[], familias={"malware": {"mitre": ["T1014"]}})))
def test_hay_una_guia_de_post_explotacion(self):
    self.assertIn("guia-post-explotacion", {d["id"] for d in rag.cargar_corpus() if d["tipo"] == "guia"})
```

- [ ] **Step 2: Ver el rojo** · Expected: FAIL (faltan 3 mapeos y fichas MITRE).
- [ ] **Step 3: Ampliar la allowlist** con T1548, T1136, T1098, T1565, T1070, T1498, T1499, T1041, T1071, T1014, T1486, T1059 (comentadas por familia como las actuales).
- [ ] **Step 4: Fichas curadas** en `curado.jsonl`: `mapeo-abuso_de_cuenta` (FORZAR_CAMBIO_PASS, D3-AL), `mapeo-exfiltracion` (BLOQUEAR_DESTINO en el borde, nunca automática), `mapeo-malware` (AISLAR_NODO, D3-NI); D3FEND nuevas solo con ID comprobado (al menos la de filtrado de salida para BLOQUEAR_DESTINO; si no existe una de limitación de tasa, el mapeo de DoS se queda con D3-NTF/ITF y LIMITAR_BANDA); `guia-post-explotacion` (tipo `guia`): por qué bloquear la IP externa no remedia un host comprometido y qué comprobar antes de «erradicado» (OBS_PROCESOS, OBS_CONEXIONES, OBS_PUERTOS) y cuándo AISLAR_NODO. Formato y tono de las fichas actuales.
- [ ] **Step 5: Compilar y reindexar** — `PYTHONPATH=.:backend python3 -m mdr.explicacion.extraer_attack` · Expected: «no halladas» vacío; luego `--indexar`.
- [ ] **Step 6: Verde y suite** — backend completo · Expected: OK (incluidos `test_rag_indice` y la cobertura de descartes).
- [ ] **Step 7: Commit** — `feat(corpus): fichas de las 10 familias, D3FEND comprobadas y guía de post-explotación`

---

### Task 6: El Asistente IA con fichas de referencia

**Files:**
- Modify: `backend/mdr/servicio/asistente_ia.py` (`_construir_prompt`, `preguntar`; nueva `conocimiento_para`)
- Test: `backend/tests/test_asistente_ia.py`

**Interfaces:**
- Consumes: `rag.cargar_indice`, `rag.recuperar`, `rag.embedder_por_defecto`; tipo `guia` (tarea 5).
- Produces: `conocimiento_para(pregunta: str, indice: list | None, embedder, k: int = 3) -> list[dict]` — hasta k fichas de tipo `guia`, `mapeo` o `d3fend` por coseno; `[]` si falta índice o embedder, o si falla. `preguntar(..., recuperar=None)`: inyectable en pruebas; por defecto carga el índice una vez y usa el embedder por defecto.

- [ ] **Step 1: Pruebas en rojo**

```python
def test_el_prompt_lleva_el_conocimiento_separado_de_la_telemetria(self):
    p = asistente_ia._construir_prompt("¿qué compruebo tras un FIM?", {}, conocimiento=[{"titulo": "Guía", "texto": "OBS_PROCESOS"}])
    self.assertIn("Conocimiento de referencia", p); self.assertIn("OBS_PROCESOS", p)
    self.assertLess(p.index("Conocimiento de referencia"), p.index("<pregunta>"))
def test_sin_indice_responde_como_hoy(self):                   # recuperar devuelve [] -> prompt sin el bloque
def test_conocimiento_para_solo_guia_mapeo_y_d3fend(self):     # índice falso con regla/mitre/guia -> solo guia
```

- [ ] **Step 2: Ver el rojo** — Run: `PYTHONPATH=.:backend python3 -m unittest discover -s backend/tests -p test_asistente_ia.py` · Expected: FAIL.
- [ ] **Step 3: Implementar.** Bloque «Conocimiento de referencia (procedimientos generales, NO describe esta red)» antes de la telemetría; la regla 2 del prompt se matiza: los hechos de la red solo de la telemetría; las recomendaciones pueden apoyarse en el conocimiento de referencia.
- [ ] **Step 4: Verde y suite** · Expected: OK.
- [ ] **Step 5: Commit** — `feat(asistente-ia): fichas de referencia del corpus en las respuestas`

---

### Task 7: Medición final y documentación

**Files:**
- Create: `evaluacion/resultados/rag-agentico-modelos/AAAA-MM-DD-despues-fija.md` (y `-despues-pepo.md`)
- Modify: `evaluacion/resultados/rag-agentico-modelos/README.md`, `CHANGELOG.md`, `README.md` (recuento de pruebas)

- [ ] **Step 1: Las tres suites** (Global Constraints) · Expected: todo OK; la de evaluación confirma las métricas canónicas intactas.
- [ ] **Step 2: Medición final** con los mismos comandos que la tarea 1 (fija; y Pepo con `--con-sintesis --plazo 120` si hay VPN).
Expected: Hit@1 de la fija claramente por encima de la línea base en las familias con técnica conocida; menos caídas a plantilla con Pepo.
- [ ] **Step 3: Documentar** — tabla antes/después en el README de resultados (mismo banco de 43, mismas condiciones); línea en CHANGELOG; recuento de pruebas en README.
- [ ] **Step 4: Prueba en vivo** (opcional, con el banco y la demo del servidor): `modelo.sh pepo`, lanzar D1 y la FIM en middleware, y comprobar en la traza que `pasajes_usados` empieza por `mitre-T1110` y por `mitre-T1565` respectivamente; volver a `modelo.sh ninguno`.
- [ ] **Step 5: Commit** — `docs(rag): medición antes y después de las mejoras`

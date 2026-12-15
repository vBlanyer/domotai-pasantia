# domotai-pasantia — Motor de triaje de seguridad asistido por LLM

Prototipo de pasantía en Domotai: un **motor de triaje** que ingiere alertas de seguridad (Wazuh emula el
SIEM del cliente), las clasifica y prioriza, **justifica cada decisión con un modelo de lenguaje**, y ejecuta
respuestas contenidas con validación humana — todo medible contra el método tradicional de referencia (el
nivel de regla de Wazuh). El problema: el analista se ahoga en falsos positivos. La hipótesis: un triaje
asistido por IA, **explicable y con la continuidad del servicio del cliente como restricción**, reduce ese
ruido sin cortar lo que el negocio necesita.

---

## ▶ Pruébalo en pocos pasos

Dos caminos. El **rápido** no necesita Docker ni GPU y demuestra el resultado central en ~1 minuto; es el
recomendado para una primera prueba. El **completo** levanta la demo en vivo.

### 1) Rápido — solo Python (sin Docker, sin GPU, sin npm)

**Requisitos:** Python 3 (probado en 3.14) + PyYAML. Nada más (sin `pip`/`venv`/`pytest`). Desde la raíz del repo:

```bash
# a. Las suites del núcleo deben dar OK (≈80 s en total)
PYTHONPATH=.:backend python3 -m unittest discover -s backend/tests       # 1869 tests
PYTHONPATH=.:backend python3 -m unittest discover -s evaluacion/tests    # 71 tests

# b. Reproduce la evaluación frente al baseline de Wazuh (determinista, sin modelo)
PYTHONPATH=.:backend python3 -m evaluacion.campana --sin-llm
```

El paso **b** imprime la tabla comparativa (idéntica a [`evaluacion/resultados/tabla.md`](evaluacion/resultados/tabla.md)):
el prototipo logra una **tasa de FP de 0.038** frente a **0.308** del baseline de Wazuh en su umbral óptimo, con
**recall 0.667** frente a 0.929, sobre la partición de evaluación de **417 alertas**: las 61 amenazas que pierde son
todas un ataque lento desde la IP del administrador (sin él, recall **1.000** frente a 0.893). (Si prefieres no ejecutar nada, esas cifras
ya están comprometidas en [`evaluacion/resultados/`](evaluacion/resultados/README.md).)

### 2) Completo — demo en vivo con Docker

**Requisitos:** Docker + Containerlab + Node/npm (para compilar el frontend una sola vez tras clonar,
ya que `frontend/dist` está en `.gitignore`: `cd frontend && npm ci && npm run build`; en el paquete de
distribución `deploy/empaquetar.sh` ya viene precompilado).

```bash
sh lab/banco/construir-imagen.sh        # construir la imagen de los nodos (una sola vez)
sh lab/lab.sh up banco                   # 14 nodos + Wazuh + monitor de salud
sh lab/banco/banco.sh aprovisionar       # mínimo privilegio del conector — OBLIGATORIO tras cada 'up'

# arrancar el daemon (lee las alertas de Wazuh y decide; --web levanta el frontend)
export TRIAJE_NODO_GESTION=clab-banco-mdr-siem
export TRIAJE_SALUD_CONTENEDOR=clab-banco-mdr-siem:/var/log/banco/salud.jsonl
export PYTHONPATH=".:backend"
docker exec clab-red-cliente-wazuh sh -c 'tail -n0 -F /var/ossec/logs/alerts/alerts.json' \
  | python3 -m mdr.servicio.stream - backend/mdr/perfiles/bancario.yml \
      lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json --web
#   → consola en http://127.0.0.1:8787
```

En otra terminal, **lanza ataques** por menú: `sh lab/banco/banco.sh atacar`. Atajo para relanzar el daemon:
`sh lab/banco/reiniciar.sh`. El runbook operativo completo (pantallas, flags y solución de problemas) es
**[`docs/RUNBOOK.md`](docs/RUNBOOK.md)**.

> El LLM (`--con-llm`) y el RAG necesitan GPU/conda (o el sustituto con Claude Code,
> [`lab/scripts/llm_claude.py`](lab/scripts/llm_claude.py)) y **no hacen falta** para validar el resultado
> central: la decisión y la evaluación son 100 % deterministas. Sin él, la justificación es por plantilla,
> instantánea.
>
> El **modo agente de mitigación** (`--agente`, ReAct) es otra opción (experimental): en vez de aplicar la
> política directa, un agente decide la estrategia de contención —primero en el host atacado, y escala al
> cortafuegos solo si falla—, siempre bajo el filtro del perfil (auto lo permitido, pregunta lo retenido).
> El camino por defecto, sin `--agente`, es la política determinista. Detalle y flags en el **[`docs/RUNBOOK.md`](docs/RUNBOOK.md)**.

---

## Qué hay construido hoy

| Componente | Dónde | Estado |
|------------|-------|--------|
| **Motor de triaje** (ingesta → clasifica → política → perfil de cliente → traza → acción con validación humana) | [`backend/mdr/`](backend/mdr/) | Funcional, **1869 tests** |
| **Justificador con LLM real + RAG** (LLM local o remoto Pepo/`soresu-llm`; recuperación aumentada local con embedder bge-m3 sobre corpus de MITRE/D3FEND/reglas/descartes, dependiente de la clase decidida) | [`backend/mdr/explicacion/justificador_llm.py`](backend/mdr/explicacion/justificador_llm.py), [`backend/mdr/explicacion/rag.py`](backend/mdr/explicacion/rag.py) | Funcional (GPU local o Pepo) |
| **Daemon en tiempo real** (agrupa en incidentes; valida con el analista; `--sin-llm`/`--con-llm`/`--agente`; healthcheck `/healthz`) | [`backend/mdr/servicio/stream.py`](backend/mdr/servicio/stream.py) | Funcional |
| **Consola web** (17 vistas en el menú: Panel, Consola, Aprobaciones, Contenciones activas + *kill switch*, Decisiones, Incidentes, **Red**, Ubicaciones, Watchlist, Trazas, **Asistente IA**, Informe en PDF, Políticas de respuesta, Asistente de red, Conectividad v2, Operadores y Estado de servicios) | [`backend/mdr/servicio/tablero.py`](backend/mdr/servicio/tablero.py), [`frontend/`](frontend/) | Funcional, **614 tests** (React/TS) |
| **Agente de mitigación** (ReAct: contiene en el host, escala al cortafuegos solo si falla; respeta el filtro del perfil) | [`backend/mdr/explicacion/agente_mitigacion.py`](backend/mdr/explicacion/agente_mitigacion.py) | Funcional, salida restringida por esquema; experimental |
| **Laboratorio** (Containerlab: red de cliente con Wazuh, auditor Nmap, objetivos; banco de 14 nodos con lanzador de las 10 familias; oficina; laboratorio portátil sin Containerlab; demo de geolocalización) | [`lab/`](lab/) | Ejecutable, **218 tests** del banco + 9 de la oficina + 14 del portátil + 12 de la demo |
| **Despliegue en producción** (instalar.sh, `mdr configurar · analista · operador-db · bd-estado · estado · escanear · instalar-geoip · validar-politica`, política de la empresa en `politica.yml`, PostgreSQL + RBAC por token, servicio systemd, paquete del cliente) | [`deploy/`](deploy/), [`bin/mdr`](bin/mdr) | Funcional; manual de producción |
| **Dataset etiquetado** (813 alertas VP/FP/PROPIA/no_soportada; particionado 396/417 a priori por campaña) | [`lab/dataset/`](lab/dataset/) | Cerrado, **40 tests** |
| **Marco de evaluación** (métricas contra el baseline de Wazuh + evaluación ampliada del banco de 10 familias) | [`evaluacion/`](evaluacion/) | Funcional, **71 tests**; campañas ejecutadas |
| **Endurecimiento a producción** (persistencia al reiniciar, supervisión systemd + `/healthz`, retención de traza, *kill switch*, receptor de alertas por red con lista blanca, validador del *ruleset* del cliente) | [`deploy/`](deploy/), [`backend/mdr/`](backend/mdr/) | Hecho; ver [guía de integración](docs/04-fase4-diseno-de-arquitectura/integracion-en-produccion.md) |

**La idea intelectualmente central:** la decisión clasificación→acción **no la toma el modelo**. La toma una
**política determinista** que *propone* una acción y un **perfil de cliente configurable** que la *filtra*
(permite / degrada / veta). Ejemplo probado: bloquear el puerto 443 se permite en un perfil residencial pero
se degrada en uno bancario, porque ese puerto presta el servicio. El LLM justifica; no manda.

**Y la idea del alcance honesto:** qué hace el motor con cada alerta lo decide un **registro de familias
extensible** ([`backend/mdr/familias.yml`](backend/mdr/familias.yml), hoy **10 familias** alineadas a MITRE ATT&CK),
con tres niveles de respuesta — **actuar** (contener con el catálogo cerrado), **triar y encaminar** (clasificar
y derivar con contexto MITRE, sin contener) y **no soportada** (a juicio humano, severidad intacta). Añadir una
familia es una línea; la cobertura real por cliente es *lo que su SIEM detecta ∩ lo que el registro cubre*
(medible con `PYTHONPATH=backend python3 -m mdr.herramientas.validar_reglas <muestra-alerts.json>` sobre una exportación del
`alerts.json` del cliente — p. ej. `PYTHONPATH=backend python3 -m mdr.herramientas.validar_reglas "lab/campañas/2026-08-31-evaluacion/alerts.json"`).
Así el sistema **dice la verdad** en el borde de su competencia en vez de inventar una respuesta.

## Cómo está organizado el repositorio

```
.
├── backend/            Producto: motor de triaje MDR en Python (backend/mdr/: datos/ entrada/ motor/
│                       accion/ explicacion/ servicio/ herramientas/ + backend/tests/)
├── frontend/           Producto: consola web (React/TS/Vite) que sirve el daemon
├── bin/                Producto: la herramienta de administración `mdr` (configurar, estado, analista…)
├── deploy/             Producto: despliegue en producción (instalar.sh, empaquetar.sh, unidad systemd,
│                       triaje.env.ejemplo, perfil.ejemplo.yml, politica.ejemplo.yml)
├── infra/aws/          Despliegue en AWS (OpenTofu): mdr/ (producción) y laboratorio/ (pruebas), con su
│                       módulo común; probado sin cuenta (emulador, simulacros), sin apply real
├── evaluacion/         Arnés de evaluación contra el baseline + resultados medidos
├── lab/                Laboratorio: banco y oficina en Containerlab, dataset etiquetado, topologías,
│                       campañas y `lab/banco/reiniciar.sh`
├── docs/               Documentación unificada: RUNBOOK.md, fases (00-general … 07-fase7), manuales,
│                       informe LaTeX (docs/report/), guías de prueba (docs/pruebas/) y archivo/
├── README.md           Qué es el proyecto y qué hay construido
└── CHANGELOG.md        Qué cambió en cada versión
```

En detalle:

- **[`backend/mdr/`](backend/mdr/)** — el motor de triaje, el daemon y la API (Fase 5). *Producto.*
- **[`frontend/`](frontend/)** — la consola web (React/TS) que sirve el daemon. *Producto.*
- **[`deploy/`](deploy/)** — artefactos de despliegue (systemd, wrapper, `/healthz`, retención). *Producto.*
- **[`evaluacion/`](evaluacion/resultados/README.md)** — el marco de medición y los resultados (Fase 6).
- **[`lab/`](lab/)** — el laboratorio ejecutable, el banco (`lab/banco/reiniciar.sh`) y el dataset (Fase 3).
- **[`docs/`](docs/README.md)** — la documentación completa unificada (fases 0–7, informe, runbook y guías de prueba). La
  **integración en producción**, la **hoja de ruta de cierre** y los **requisitos del cliente/gobernanza** están
  en [`docs/04-fase4-diseno-de-arquitectura/`](docs/04-fase4-diseno-de-arquitectura/).
- **[`docs/pruebas/`](docs/pruebas/)** — guías de prueba y evidencia por escenario.
- **[`docs/RUNBOOK.md`](docs/RUNBOOK.md)** — cómo operar el sistema completo paso a paso.
- **Manual de usuario** — puesta en marcha en el laboratorio, cada vista de la consola web, Conectividad, Políticas y
  el perfil de la red:
  [`docs/07-fase7-documentacion-e-informe-final/manual-de-usuario.md`](docs/07-fase7-documentacion-e-informe-final/manual-de-usuario.md).
- **Manual de producción** — el manual para el cliente: instalar el MDR en un equipo de su red, usar
  la consola y mantenerlo, sin nada del laboratorio:
  [`docs/07-fase7-documentacion-e-informe-final/manual-de-produccion.md`](docs/07-fase7-documentacion-e-informe-final/manual-de-produccion.md).
- **Referencia de API** — endpoints HTTP del daemon (`/api/*`, `/healthz`):
  [`docs/07-fase7-documentacion-e-informe-final/referencia-api.md`](docs/07-fase7-documentacion-e-informe-final/referencia-api.md).
- **[`CHANGELOG.md`](CHANGELOG.md)** — qué cambió en cada versión (v1.0, v1.1 y posteriores).
- **[`docs/archivo/`](docs/archivo/)** — archivo del **proceso de desarrollo** (planes/specs); no es diseño vigente.
  El **material de referencia superado** del propio diseño vive aparte, en
  [`docs/material-superado/`](docs/material-superado/).

## Estado y resultado medido

Fases 1–6 completas; la 7 (informe final) con borrador completo compilado en
[`docs/report/`](docs/report/). El estado vivo, las decisiones cerradas y los riesgos están en
[`docs/00-general/estado-y-riesgos.md`](docs/00-general/estado-y-riesgos.md).

**Resultado (partición de evaluación de 417 alertas, perfil empresarial):** frente al nivel de regla de Wazuh en
su umbral óptimo (nivel ≥ 5), el prototipo reduce la tasa de falsos positivos de **0.308 a 0.038** (122 VP, 9 FP,
225 VN, 61 FN). Los 61 falsos negativos son todos el **ataque lento** desde la IP declarada del administrador, un
punto ciego declarado de antemano: con él, recall **0.667** vs 0.929 y F1 0.777 vs 0.800; **sin él** (n=356),
recall **1.000** vs 0.893 y F1 **0.964** vs 0.719. Escala al analista el 24,9 % (104/417); de 27 contenciones
automáticas, 4 indebidas (un técnico legítimo que entra desde fuera). La partición anterior de 300 alertas
(FP 0.009, recall 1.000) queda como un paso de la progresión, y hay una evaluación aparte en el laboratorio del
banco. Fuente: [`evaluacion/resultados/`](evaluacion/resultados/README.md) y el capítulo de resultados del informe.

Decisión de diseño: el clasificador **no** es un codificador con ajuste fino, sino un **árbol de decisión**
([`arbol.py`](backend/mdr/motor/arbol.py)) que valida y descubre reglas para el baseline determinista auditable — la
escala honesta para un dataset de unos cientos de filas. El justificador LLM sí es real.

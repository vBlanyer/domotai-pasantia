# El RAG agéntico con distintos modelos generadores

Una ejecución del banco del RAG (`evaluacion/simular_ataques_rag.py --con-sintesis`) por modelo
generador. Las comparaciones de noviembre (tabla de abajo) usan el banco de entonces (16 alertas de
cuatro familias) y el corpus de entonces (35 fichas); la sección del 15/12 usa el banco de 43 alertas
de 10 familias y el corpus ampliado (`evaluacion/simulaciones/ataques.jsonl`, `backend/mdr/corpus/`). En cada comparación, el mismo corpus y el mismo *embedder* local
(`bge-m3`). Solo cambia el modelo que formula la consulta agéntica y redacta la justificación. La
columna «Fija» de cada fichero no usa generador y es la misma en todos.

| Fichero | Generador | Cómo se sirvió | Tiempo en el portátil |
|---|---|---|---|
| `2026-11-16-llama-3.2-1b-q4.md` | Llama 3.2 1B (Q4, local) | `lab/scripts/llm-server.sh modelos/llama-3.2-1b-q4.gguf` | 21 min |
| `2026-11-16-qwen2.5-3b-instruct-q4_0.md` | Qwen2.5 3B Instruct (Q4_0, local) | `lab/scripts/llm-server.sh modelos/qwen2.5-3b-instruct-q4_0.gguf` | 18 min |
| `2026-11-16-foundation-sec-8b-instruct-q4_k_m.md` | Foundation-Sec-8B-Instruct (Q4_K_M de mradermacher, local) | `lab/scripts/llm-server.sh modelos/foundation-sec-8b-instruct-q4_k_m.gguf` y el banco con `--plazo 900` | 67 min |
| `2026-11-16-claude-haiku.md` | Claude Haiku | `lab/scripts/llm_claude.py --modelo haiku` | 7 min |
| `2026-11-16-claude-sonnet.md` | Claude Sonnet | `lab/scripts/llm_claude.py --modelo sonnet` | 6 min |
| `2026-12-01-pepo-soresu-llm.md` | Pepo (`soresu-llm`, servidor privado VPN) | `LLM_BASE_URL=https://10.8.0.8/v1` (`LLM_MODELO=soresu-llm`, `temperature=0`) | 2,5 min (152 s · media 2,8 s) |

Los ficheros `*-ronda1.md` son la primera pasada con Claude, anterior a que el banco separara las
justificaciones del modelo de las de la plantilla (commit `fdf73c5`); se conservan porque muestran la
variación entre dos ejecuciones sin temperatura fija.

**Qué mide la síntesis.** Un texto del modelo que no pasa la comprobación de anclaje se sustituye por
la plantilla (anclada por construcción), así que la «tasa de anclaje» es 1,00 siempre. Lo que mide al
modelo es cuántas justificaciones escribió él (y ancladas) y, sobre esas, cuántas citan el número de
la regla de Wazuh de la alerta (`termino_esperado`).

**Límites.** Los modelos de Claude se sirven con `claude -p` a través del sustituto de
`llm-server`: no se puede fijar la temperatura a 0 (no es reproducible, RNF-03), los enunciados
salen del equipo (solo datos sintéticos del banco) y no son el modelo que se despliega. Sirven
para comparar modelos entre sí, no para fijar una cifra del producto.

## Añadir un modelo

1. Servir el modelo en `127.0.0.1:8080` con la API de `llama-server` (`llama-server` con otro
   `.gguf`, o `python3 lab/scripts/llm_claude.py --modelo <m>`), y el *embedder* como siempre.
2. `python3 -m evaluacion.simular_ataques_rag --con-sintesis --salida-dir <carpeta temporal>`
3. Copiar el informe aquí como `AAAA-MM-DD-<modelo>.md`, añadir su fila a esta tabla y a la
   tabla `tab:modelos` del informe (`documentacion/report/ip6_resultados.tex`).

## Antes y después de las mejoras del RAG (15/12/2026)

Mismo banco (43 alertas de 10 familias, `evaluacion/simulaciones/ataques.jsonl`), mismo *embedder*
(`bge-m3`) y mismas condiciones; solo cambia el código de recuperación, el prompt y el corpus
(cupos anclados a la técnica y la familia, consulta agéntica limpia, prompt del justificador, fichas
de las 10 familias). Ficheros: `2026-12-15-antes-{fija,pepo}.md` y `2026-12-15-despues-{fija,pepo}.md`.
La «fija» se midió con un generador inalcanzable a propósito, así que su columna agéntica es igual a la fija.

| Métrica | Antes (fija) | Después (fija) | Antes (Pepo, agéntica) | Después (Pepo, agéntica) |
|---|---|---|---|---|
| Hit Rate@1 | 0,44 | 1,00 | 0,42 | 1,00 |
| Hit Rate@3 | 0,65 | 1,00 | 0,67 | 1,00 |
| Hit Rate@5 | 0,70 | 1,00 | 0,67 | 1,00 |
| MRR | 0,56 | 1,00 | 0,54 | 1,00 |

Con Pepo (`soresu-llm`, plazo de 120 s), la síntesis:

| Síntesis | Antes | Después |
|---|---|---|
| Tasa de anclaje | 1,00 | 1,00 |
| Tasa de término (regla de Wazuh citada) | 0,12 | 1,00 |
| Cayeron a la plantilla | 5 de 43 | 0 de 43 |
| Escritas por el modelo | 38 de 43 | 43 de 43 |
| Llamadas al modelo | 129 | 45 |

Las llamadas al modelo bajan de 129 a 45 porque la consulta agéntica solo se forma ahora cuando no hay ficha exacta de la técnica; no es una mejora de latencia (la media por llamada pasó de 1,6 s a 2,4 s). Es una sola ejecución sobre 43 alertas, no una distribución.

Hit Rate@3 por familia (consulta fija; cifras calculadas a posteriori con un script puntual que no está en el repositorio, tanto las de «antes» como las de «después»; el desglose por familia «antes» no figuraba en los informes `antes-*.md` y procede de la medición inicial, no publicada con desglose por familia): antes, `abuso_de_cuenta`, `exfiltracion` y `malware` daban
0 de 4; después, las diez familias dan el 100 % (entre 4 y 5 alertas por familia: `reconocimiento`, `servicio_expuesto` y `explotacion_conocida` tienen 5). La decisión del motor no cambia: las
cifras canónicas de la campaña (n=417) siguen intactas.

### Cómo leer estas cifras (lo estructural y lo medido)

Hay que leer el salto de Hit@1 con cautela. En 39 de las 43 alertas del banco, la ficha esperada
está entera dentro de las fichas que el motor ancla por construcción (`fichas_ancladas`: la MITRE de
la técnica de la alerta y el mapeo de su familia; en las familias nuevas, el esperado es literalmente
`[mitre-<técnica>, mapeo-<familia>]`). Una vez que las fichas existen en el corpus, el acierto en esas
alertas se sostiene por construcción, no porque la similitud semántica haya mejorado. Lo que de verdad
arregló la recuperación fue rellenar el corpus (las familias nuevas no tenían ficha) y anclar; el
Hit@1 de las alertas cuya etiqueta es correcta es estructural.

Las que quedaban fuera eran las alertas reales etiquetadas por Wazuh (`sim-rc-real-01/02`, reglas
5706 y 5701, y `sim-se-real-02`, telnet): su etiqueta (T1021.004, T1190, T1110) no es una técnica de
su familia, y el anclaje a la etiqueta ponía primero una ficha MITRE ajena. Con el orden
corregido (si la técnica anclada no figura en las técnicas que `familias.yml` registra para la
familia, el mapeo de la familia va delante y la ficha MITRE se conserva detrás), su recuperación pasó de
`[mitre-T1021.004, mapeo-reconocimiento, d3fend-D3-NTF]` a `[mapeo-reconocimiento, mitre-T1021.004,
d3fend-D3-NTF]` (y de igual modo las otras dos), y el Hit@1 global de 0,93 a 1,00. Es una corrección del
orden, no una mejora de la similitud: la ficha `mitre-T1046` (o `mitre-T1133` en el telnet), que el
banco da como esperada junto al mapeo, sigue sin entrar entre las tres primeras en esas alertas. La ficha MITRE de la etiqueta de Wazuh (`mitre-T1021.004`, `mitre-T1190`, `mitre-T1110`), que
no describe un escaneo, sigue en la segunda posición; el Hit@1 de 1,00 en esas alertas sale de que
`mapeo-<familia>` está en el esperado, no de haber encontrado la técnica correcta.

Las cifras de Pepo y de la fija de esta sección se volvieron a medir tras ese cambio (versión del
justificador `llm-9`, que también neutraliza las técnicas ajenas en los títulos de los pasajes).

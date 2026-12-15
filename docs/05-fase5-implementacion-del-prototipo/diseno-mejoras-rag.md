# Diseño: mejoras del RAG para que el modelo justifique mejor

> 15/12/2026 · Acordado en conversación con el usuario tras la demo del servidor del cliente. Unifica
> dos análisis (el nuestro y uno externo), contrastados contra el código y contra la traza en vivo.
> Ejecución: después de la presentación.

## Por qué

El RAG alimenta la justificación que lee el analista y, con un modelo conectado (Pepo o local), la
calidad de esa justificación depende de lo que recupera. La traza del 14/12 con Pepo muestra fallos
concretos:

- La búsqueda es solo por coseno (`rag.recuperar`, k=3). Para una fuerza bruta (T1110) recupera
  primero `mitre-T1046` (descubrimiento de red) y nunca `mitre-T1110`, aunque existe; para T1078
  tampoco sale `mitre-T1078`.
- El corpus cubre bien 4 de las 10 familias: faltan `mapeo-abuso_de_cuenta`, `mapeo-exfiltracion` y
  `mapeo-malware`, y las fichas MITRE de T1548/T1136/T1098, T1565/T1070, T1498/T1499, T1041/T1071,
  T1014/T1486; D3FEND solo tiene 4 fichas.
- La consulta agéntica de Pepo trae ruido que la limpieza deja pasar (`**Análisis de la Alerta**`,
  `` Búsqueda: `regla 5763 AND T1110 AND servicio ssh ``), y vuelve a meter el número de regla.
- El prompt del justificador escribe «origen de la actividad None» y exige «Menciona siempre la
  dirección de origen» en alertas sin IP (FIM, malware, abuso de cuenta); no pide citar la regla
  (Pepo la cita 0,07); y no recibe el contexto de compromiso que sí narra la plantilla.
- Una técnica vecina citada desde un pasaje hace que `verificar_anclaje` descarte el texto y caiga a la
  plantilla.
- Las fichas `vuln-objetivo-*` describen el host antiguo del laboratorio y compiten en el índice.
- El banco del RAG (16 alertas, 4 familias) no mide las 6 familias nuevas.
- El Asistente IA no usa el corpus.

## Objetivos

1. Recuperar la ficha correcta primero cuando la alerta trae una técnica o familia conocida.
2. Cubrir las 10 familias en el corpus.
3. Que la consulta agéntica no ensucie la búsqueda y solo se use cuando aporta.
4. Que el prompt sea correcto para alertas sin IP, pida la regla y lleve el contexto de compromiso.
5. Medir antes y después sobre un banco de las 10 familias.
6. Que el Asistente IA responda preguntas operativas con el corpus.

## No objetivos / anti-objetivos

- **La decisión no cambia.** Ni clase, ni acción, ni `requiere_humano`: las métricas canónicas del
  motor (P 0,931 · R 0,667 · F1 0,777 · FP 0,038, n=417) deben salir idénticas.
- Sin dependencias nuevas (stdlib + PyYAML); sin reordenador neuronal ni BM25 en esta ronda (queda
  como opción si las cifras lo piden).
- No inventar identificadores: toda ficha MITRE sale de `enterprise-attack.json` con el extractor;
  todo ID D3FEND se comprueba en d3fend.mitre.org antes de añadirse.
- No tocar la demo del servidor ni el modo determinista por defecto.

## Enfoques considerados

| Enfoque | Qué cambia | Pros | Contras |
|---|---|---|---|
| **A. Cupos anclados + coseno de relleno** (elegido) | 1 ficha MITRE de la técnica exacta (o su padre), 1 `mapeo-<familia>`, el resto por coseno con preferencia D3FEND; descartes: solo su ficha | Determinista, reproducible, unas decenas de líneas, ataca el fallo visto | Depende de que la alerta traiga técnica/familia; sin ellas queda como hoy |
| B. Híbrida BM25 + coseno con RRF | Fusión de rankings léxico y semántico | Mejora general sin metadatos | Más código, sigue sin garantizar la ficha exacta |
| C. Reordenador `bge-reranker` | Segundo modelo local | La mejor calidad general | Otra dependencia y más latencia en CPU |

A primero; B y C solo si el banco ampliado muestra huecos que A no cubre.

## Decisiones

- **Cupos** en `rag.consultar_conocimiento`: amenazas → [MITRE exacta o padre] + [mapeo de la
  familia] + relleno por coseno hasta k (en el relleno, una D3FEND va antes que cualquier otro tipo).
  Clases sin amenaza → solo `FICHA_DESCARTE[clase]` (k=1).
- **Consulta agéntica adaptativa:** solo si la alerta no tiene ficha MITRE exacta ni padre. Con ficha
  exacta, ni se llama al modelo (ahorra una llamada por alerta).
- **Limpieza de la consulta agéntica:** fuera markdown, comillas invertidas, operadores booleanos,
  `campo:valor` y números de regla.
- **Índice:** se embebe `titulo + texto`. Se excluyen del conocimiento del justificador `regla`, `vuln`
  y el tipo nuevo `guia`.
- **Prompt:** sin IP → «evento del propio host» y se pide citar activo y regla; siempre se pide citar la
  regla; contexto de compromiso con las mismas tres señales que la plantilla; en los pasajes, las
  técnicas que no son de la alerta ni padres suyas se sustituyen por «otra técnica».
- **Corpus:** allowlist del extractor ampliada a las técnicas de `familias.yml` (+T1059 de la regla
  100302); 3 mapeos nuevos; D3FEND comprobadas; una ficha `guia-post-explotacion` (tipo `guia`) para
  el Asistente IA. Invariante nuevo: cada familia de `familias.yml` tiene su mapeo y al menos una
  ficha MITRE de sus técnicas.
- **Banco:** ~40 alertas de las 10 familias (las de host sin IP llevan `origen_ip: null`), con su
  `clase`; medición inicial con el código de hoy y final con todo aplicado.
- **Asistente IA:** recupera hasta 3 fichas (`guia`, `mapeo`, `d3fend`) por la pregunta y las pasa
  como conocimiento de referencia, separado de la telemetría; sin índice o embedder, responde como hoy.

## Lo que queda al implementador

Redacción de las fichas nuevas (cortas, en español, con su acción del catálogo), las alertas del banco
ampliado y los textos exactos del prompt, dentro de lo fijado arriba.

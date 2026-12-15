# Evaluación del RAG por simulación de ataques

Sobre 43 alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida contra el `id` de ficha esperado (verdad estructural).

**Condiciones:** embedder `bge-m3-q8.gguf` (embedder_por_defecto) · generador `llm-6:soresu-llm` (generador_servidor)

## Recuperación: consulta Fija vs Agéntica

| Métrica | Fija | Agéntica |
|---|---|---|
| Hit Rate@1 | 0.44 | 0.42 |
| Hit Rate@3 | 0.65 | 0.67 |
| Hit Rate@5 | 0.70 | 0.67 |
| Precision@1 | 0.44 | 0.42 |
| Precision@3 | 0.29 | 0.28 |
| Precision@5 | 0.19 | 0.17 |
| MRR | 0.56 | 0.54 |

## Síntesis del 1B (justificación con contexto recuperado)
- Tasa de anclaje: 1.00  ·  Tasa de término: 0.12
- Justificaciones que cayeron a la plantilla: 5 de 43 (texto del modelo sin anclar, fallo o plazo superado)
- Escritas por el modelo (y ancladas): 38 de 43  ·  Término en las del modelo: 0.00

## Tiempos (plazo del banco: 120 s; producción: 120 s)
- Llamadas al modelo: 129 · media 1.6 s · máx 3.6 s · por encima de 120 s: 0

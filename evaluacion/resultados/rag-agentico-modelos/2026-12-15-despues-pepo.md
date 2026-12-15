# Evaluación del RAG por simulación de ataques

Sobre 43 alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida contra el `id` de ficha esperado (verdad estructural).

**Condiciones:** embedder `bge-m3-q8.gguf` (embedder_por_defecto) · generador `llm-8:soresu-llm` (generador_servidor)

## Recuperación: consulta Fija vs Agéntica

| Métrica | Fija | Agéntica |
|---|---|---|
| Hit Rate@1 | 0.93 | 0.93 |
| Hit Rate@3 | 1.00 | 1.00 |
| Hit Rate@5 | 1.00 | 1.00 |
| Precision@1 | 0.93 | 0.93 |
| Precision@3 | 0.61 | 0.61 |
| Precision@5 | 0.38 | 0.38 |
| MRR | 0.97 | 0.97 |

## Síntesis del 1B (justificación con contexto recuperado)
- Tasa de anclaje: 1.00  ·  Tasa de término: 1.00
- Justificaciones que cayeron a la plantilla: 1 de 43 (texto del modelo sin anclar, fallo o plazo superado)
- Escritas por el modelo (y ancladas): 42 de 43  ·  Término en las del modelo: 1.00

## Tiempos (plazo del banco: 120 s; producción: 120 s)
- Llamadas al modelo: 45 · media 2.8 s · máx 4.4 s · por encima de 120 s: 0
